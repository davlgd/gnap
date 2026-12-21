//! Children announce their public identity on a private pipe, acknowledge
//! clock and policy updates and exchange test controls with the supervisor.
//! The parent provisions peers before serving requests and owns each process.
use super::delegation::{Action, Control, Driver, Report};
use super::{Endpoint, Network, Result, Role, SETTINGS, Settings, authority, resource, wire};
use gnap_crypto::Ed25519Signer;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use tokio_rustls::TlsAcceptor;

#[path = "../../tests/support/tls.rs"]
mod certificates;

const CONTROL: Duration = Duration::from_secs(22);
const STARTUP: Duration = Duration::from_secs(15);
const STOP: Duration = Duration::from_secs(2);
const FRAME: u64 = 32768;
const STALE_IDENTITY: i32 = 42;

pub(super) fn receive<T: serde::de::DeserializeOwned>(reader: impl Read) -> Result<T> {
    let mut line = String::new();
    BufReader::new(reader.take(FRAME))
        .read_line(&mut line)
        .map_err(|_| "pipe read")?;
    if !line.ends_with('\n') {
        return Err("missing pipe frame");
    }
    serde_json::from_str(&line).map_err(|_| "invalid pipe frame")
}

pub(super) fn send(mut pipe: impl Write, data: &impl serde::Serialize) -> Result<()> {
    let mut frame = serde_json::to_vec(data).map_err(|_| "pipe encoding")?;
    frame.push(b'\n');
    if frame.len() as u64 > FRAME {
        return Err("pipe frame too large");
    }
    pipe.write_all(&frame)
        .and_then(|_| pipe.flush())
        .map_err(|_| "pipe write")
}

fn listen(role: Role) -> Result<(TcpListener, TlsAcceptor, Endpoint, Ed25519Signer)> {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| "bind")?;
    let (tls, leaf) = certificates::ephemeral("subjectAltName=IP:127.0.0.1");
    let signer = Ed25519Signer::generate(role.name()).map_err(|_| "signer")?;
    let own = Endpoint {
        role,
        port: socket.local_addr().map_err(|_| "local address")?.port(),
        certificate: leaf.to_vec(),
        jwk: signer.public_jwk().map_err(|_| "public key")?,
    };
    Ok((socket, tls, own, signer))
}

pub fn worker(role: Role) -> Result<()> {
    let (socket, tls, own, signer) = listen(role)?;
    send(std::io::stdout(), &own)?;
    let peers: Network = receive(std::io::stdin())?;
    if peers.endpoint(role) != &own {
        std::process::exit(STALE_IDENTITY);
    }
    // Losing the supervisor also closes this pipe.
    let driver = Driver::new(signer);
    let agent = driver.clone();
    let config = peers.clone();
    thread::spawn(move || {
        // The supervisor waits for each acknowledgement before writing again.
        while let Ok(command) = receive::<Control>(std::io::stdin()) {
            let report = match command {
                Control::Configure(next) => {
                    *SETTINGS.lock().unwrap() = next;
                    Report::Configured(next)
                }
                Control::Exercise(action) if role != Role::As => agent
                    .exercise(&config, role, action)
                    .unwrap_or_else(|reason| {
                        eprintln!("{} worker: {reason}", role.name());
                        Report::Failed
                    }),
                _ => Report::Failed,
            };
            if send(std::io::stdout(), &report).is_err() {
                break;
            }
        }
        std::process::exit(0);
    });
    match role {
        Role::As => {
            let server = authority::Server::new(&peers);
            wire::serve(socket, tls, &own, |req| {
                let drop_reply = peers.fixture == super::discovery::Fixture::DropReply
                    && req.method == "POST"
                    && req.header_value("signature").is_some()
                    && (req.url == own.url("/introspect") || req.url == own.url("/resources"));
                let response = server.handle(req);
                if drop_reply && response.status == 200 {
                    // Hyper closes the connection without sending a response.
                    return Err("simulated reply loss");
                }
                Ok(response)
            })
        }
        Role::Files | Role::Metadata => {
            let rs = resource::Service::new(&peers, role, driver);
            wire::serve(socket, tls, &own, |req| Ok(rs.handle(req)))
        }
    }
}

struct Process {
    child: Child,
    public: Endpoint,
    replies: mpsc::Receiver<Report>,
}

fn stop(child: &mut Child) -> Result<()> {
    drop(child.stdin.take());
    let until = Instant::now() + STOP;
    while Instant::now() < until {
        if let Ok(Some(status)) = child.try_wait() {
            return if status.success() {
                Ok(())
            } else {
                Err("child failed")
            };
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    child.wait().map_err(|_| "could not reap child")?;
    Err("child did not stop cleanly")
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = stop(&mut self.child);
    }
}

impl Role {
    fn label(self) -> &'static str {
        match self {
            Self::As => "AS",
            Self::Files => "RS1",
            Self::Metadata => "RS2",
        }
    }
}

impl Process {
    fn exchange(&mut self, control: Control) -> Result<Report> {
        send(self.child.stdin.as_mut().ok_or("closed pipe")?, &control)?;
        self.replies
            .recv_timeout(CONTROL)
            .map_err(|_| "missing worker response")
    }

    fn start(role: Role) -> Result<Self> {
        Self::spawn(
            role,
            std::env::current_exe()
                .map_err(|_| "executable")?
                .as_os_str(),
        )
    }

    fn spawn(role: Role, program: &std::ffi::OsStr) -> Result<Self> {
        let mut child = Command::new(program)
            .arg(role.name())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| "child spawn")
            .inspect_err(|reason| eprintln!("{} startup: {reason}", role.label()))?;
        let mut output = child.stdout.take().expect("piped output");
        let (send, recv) = mpsc::channel();
        let (ack, replies) = mpsc::channel();
        thread::spawn(move || {
            let _ = send.send(receive::<Endpoint>(&mut output));
            while let Ok(state) = receive::<Report>(&mut output) {
                if ack.send(state).is_err() {
                    break;
                }
            }
        });
        match recv.recv_timeout(STARTUP) {
            Ok(Ok(public)) if public.role == role => Ok(Self {
                child,
                public,
                replies,
            }),
            _ => {
                let _ = stop(&mut child);
                Err(match role {
                    Role::As => "AS failed before startup",
                    Role::Files => "RS1 failed before startup",
                    Role::Metadata => "RS2 failed before startup",
                })
            }
        }
    }

    fn configure(&mut self, state: Settings) -> Result<()> {
        match self.exchange(Control::Configure(state))? {
            Report::Configured(received) if received == state => Ok(()),
            _ => Err("settings not acknowledged"),
        }
    }

    fn provision(&mut self, peers: &Network) -> Result<()> {
        send(self.child.stdin.as_mut().expect("piped input"), peers)?;
        let ready = self.public.get("/ready")?;
        if ready.status != 200 || ready.body != self.public.role.name().as_bytes() {
            return Err("role not ready");
        }
        Ok(())
    }
}

pub struct Cluster {
    pub peers: Network,
    authority: Process,
    files: Process,
    metadata: Process,
}

impl Cluster {
    pub fn start(configure_as: impl FnOnce(&mut Network)) -> Result<Self> {
        Self::with_authority(None, configure_as)
    }

    pub fn with_authority(
        program: Option<&std::ffi::OsStr>,
        configure_as: impl FnOnce(&mut Network),
    ) -> Result<Self> {
        let mut authority = match program {
            Some(path) => Process::spawn(Role::As, path)?,
            None => Process::start(Role::As)?,
        };
        let mut files = Process::start(Role::Files)?;
        let mut metadata = Process::start(Role::Metadata)?;
        let peers = Network {
            fixture: super::discovery::Fixture::Standard,
            authority: authority.public.clone(),
            files: files.public.clone(),
            metadata: metadata.public.clone(),
        };
        let endpoints = [&peers.authority, &peers.files, &peers.metadata];
        for (i, p) in endpoints.iter().enumerate() {
            for q in &endpoints[..i] {
                if p.port == q.port
                    || p.certificate == q.certificate
                    || p.jwk.get("x") == q.jwk.get("x")
                {
                    return Err("roles share identity");
                }
            }
        }
        let mut trusted = peers.clone();
        configure_as(&mut trusted);
        for (worker, network) in [
            (&mut authority, &trusted),
            (&mut files, &peers),
            (&mut metadata, &peers),
        ] {
            worker.provision(network).inspect_err(|reason| {
                eprintln!("{} provisioning: {reason}", worker.public.role.label());
            })?;
        }
        let mut cluster = Self {
            peers,
            authority,
            files,
            metadata,
        };
        cluster.configure(|s| {
            s.files_offline = false;
            s.request_files_read = false;
            s.detailed = false;
            s.issue = false;
            s.no_derivation = false;
            s.answer = super::access::Answer::Active;
            s.registration = None;
        })?;
        Ok(cluster)
    }

    pub fn configure(&mut self, change: impl FnOnce(&mut Settings)) -> Result<()> {
        let mut state = super::settings();
        change(&mut state);
        for p in [&mut self.authority, &mut self.files, &mut self.metadata] {
            p.configure(state).inspect_err(|reason| {
                eprintln!("{} configuration: {reason}", p.public.role.label());
            })?;
        }
        *SETTINGS.lock().unwrap() = state;
        Ok(())
    }

    pub fn exercise(&mut self, action: Action) -> Result<Report> {
        let worker = if matches!(action, Action::Ineligible(_)) {
            &mut self.metadata
        } else {
            &mut self.files
        };
        worker.exchange(Control::Exercise(action))
    }

    pub fn stop_authority(&mut self) -> Result<()> {
        stop(&mut self.authority.child)
    }

    pub fn shutdown(mut self) -> Result<()> {
        stop(&mut self.metadata.child)?;
        stop(&mut self.files.child)?;
        self.stop_authority()
    }
}

// A replacement must decline the old instance's configuration. All three
// original listeners stay up while we start and reap this one process.
pub fn startup_control(original: &Network) -> Result<()> {
    let mut replacement = Process::start(Role::Metadata)?;
    send(replacement.child.stdin.as_mut().unwrap(), original)?;
    let until = Instant::now() + STOP;
    while Instant::now() < until {
        if let Some(status) = replacement.child.try_wait().map_err(|_| "startup status")? {
            return if status.code() == Some(STALE_IDENTITY) {
                Ok(())
            } else {
                Err("unexpected startup result")
            };
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err("replacement accepted stale configuration")
}

#[cfg(test)]
mod tests;
