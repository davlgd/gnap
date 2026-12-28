//! Keep the TLS endpoint pinned while restarting the AS behind it.
//! Exchange synthetic requests through private pipes. Only the test supervisor
//! can stop the worker parked at the SQLite boundary.

use crate::{Case, Result, roles};
use gnap::{
    client::{HttpRequest, HttpResponse},
    types::key::KeyObject,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const FRAME: u64 = 192 * 1024;
const PAUSE: Duration = Duration::from_secs(8);

// The SDK's request has no serde representation. Preserve its ordered fields and bytes.
#[derive(Serialize, Deserialize)]
struct Call {
    origin: String,
    registered: KeyObject,
    mode: Case,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn line(pipe: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    pipe.take(FRAME)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| "worker read")?;
    if bytes.pop() != Some(b'\n') {
        return Err("missing or oversized worker frame");
    }
    Ok(bytes)
}

fn send(pipe: &mut impl Write, value: &impl Serialize) -> Result<()> {
    let mut data = serde_json::to_vec(value).map_err(|_| "worker encoding")?;
    data.push(b'\n');
    if data.len() as u64 > FRAME {
        return Err("oversized worker frame");
    }
    pipe.write_all(&data)
        .and_then(|_| pipe.flush())
        .map_err(|_| "worker write")
}

// A normal call reopens SQLite in the same process, including after a lost reply.
pub fn serve() -> Result<()> {
    let mut input = io::stdin().lock();
    loop {
        let c: Call = serde_json::from_slice(&line(&mut input)?).map_err(|_| "invalid call")?;
        let request = HttpRequest {
            method: c.method,
            url: c.url,
            headers: c.headers,
            body: c.body,
        };
        let response = roles::handle(&c.origin, c.registered, c.mode, &request).map(|r| Reply {
            status: r.status,
            headers: r.headers,
            body: r.body,
        });
        send(&mut io::stdout().lock(), &response)?;
    }
}

pub struct Worker {
    child: Child,
    replies: BufReader<ChildStdout>,
    pub dropped: bool,
}

impl Worker {
    pub fn spawn() -> Result<Self> {
        let mut child = Command::new(std::env::current_exe().map_err(|_| "test binary")?)
            .arg("authority")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "worker start")?;
        let replies = BufReader::new(child.stdout.take().unwrap());
        Ok(Self {
            child,
            replies,
            dropped: false,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn handle(
        &mut self,
        origin: &str,
        registered: KeyObject,
        mode: Case,
        r: HttpRequest,
    ) -> Result<HttpResponse> {
        let rotating = r.method == "POST" && r.url.starts_with(&format!("{origin}/token/"));
        send(
            self.child.stdin.as_mut().unwrap(),
            &Call {
                origin: origin.into(),
                registered,
                mode,
                method: r.method,
                url: r.url,
                headers: r.headers,
                body: r.body,
            },
        )?;
        if rotating && let Some(stage) = mode.interrupt() {
            self.restart(stage)?;
            self.dropped = true;
            return Err("interrupted rotation");
        }
        let mut data = line(&mut self.replies)?;
        // The reused grant store records one commit duration on replacement.
        if let Some(ns) = data.strip_prefix(b"commit_ns ") {
            assert!(!ns.is_empty() && ns.iter().all(u8::is_ascii_digit));
            data = line(&mut self.replies)?;
        }
        let response: Option<Reply> = serde_json::from_slice(&data).map_err(|_| "invalid reply")?;
        let Some(r) = response else {
            assert!(rotating && matches!(mode, Case::ReopenAfter | Case::ReopenBefore));
            self.dropped = true;
            return Err("lost rotation reply");
        };
        Ok(HttpResponse {
            status: r.status,
            headers: r.headers,
            body: r.body,
        })
    }

    fn restart(&mut self, stage: &str) -> Result<()> {
        let deadline = Instant::now() + PAUSE;
        while !Path::new("marker").exists() {
            if Instant::now() >= deadline || self.child.try_wait().map_err(|_| "worker")?.is_some()
            {
                return Err("worker did not park");
            }
            thread::sleep(Duration::from_millis(5));
        }
        let marker = fs::read_to_string("marker").map_err(|_| "missing commit marker")?;
        let (actual, time) = marker.split_once(' ').ok_or("commit marker")?;
        if actual != stage || time.parse::<u128>().is_err() {
            return Err("wrong commit boundary");
        }
        self.child.kill().map_err(|_| "worker stop")?;
        assert!(!self.child.wait().map_err(|_| "worker exit")?.success());
        *self = Self::spawn()?;
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
