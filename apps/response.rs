//! Run one outbound HTTP exchange on a synchronous application worker.
use gnap_client::HttpResponse;
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};

#[path = "response_headers.rs"]
mod response_headers;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Runtime,
    Headers,
    Body,
    Size,
    Deadline,
}

/// The shorter wait applies to headers and then to each body chunk.
/// The absolute deadline is never extended by progress.
pub(crate) fn receive(
    request: reqwest::RequestBuilder,
    wait: Duration,
    total: Duration,
    limit: usize,
) -> Result<HttpResponse, Failure> {
    let runtime = build_runtime().map_err(|_| Failure::Runtime)?;
    let result = runtime.block_on(async {
        let end = Instant::now() + total;
        let result = timeout_at(end, collect(request, wait, limit)).await;
        // Tokio can poll a ready response first when both futures are ready.
        if Instant::now() >= end {
            return Err(Failure::Deadline);
        }
        result.unwrap_or(Err(Failure::Deadline))
    });
    // Drop the transport tasks even on timeout. A platform DNS lookup that
    // already started can finish independently of the application worker.
    runtime.shutdown_background();
    result
}

fn build_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    #[cfg(test)]
    if fixture::FAIL_NEXT_BUILD.replace(false) {
        return Err(std::io::Error::other("simulated runtime failure"));
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

async fn collect(
    request: reqwest::RequestBuilder,
    wait: Duration,
    limit: usize,
) -> Result<HttpResponse, Failure> {
    let mut response = timeout(wait, request.send())
        .await
        .map_err(|_| Failure::Headers)?
        .map_err(|_| Failure::Headers)?;
    let status = response.status().as_u16();
    let headers = response_headers::capture(response.headers());
    let mut body = Vec::new();
    while let Some(chunk) = timeout(wait, response.chunk())
        .await
        .map_err(|_| Failure::Body)?
        .map_err(|_| Failure::Body)?
    {
        if chunk.len() > limit - body.len() {
            return Err(Failure::Size);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    thread_local! {
        pub(super) static FAIL_NEXT_BUILD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn accept(listener: &TcpListener) -> TcpStream {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    return socket;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("missing connection: {e}"),
            }
        }
    }

    /// Exercise the application's real HTTP reader with repeated fields
    /// that cannot be represented by HeaderValue::to_str.
    pub(crate) fn cache_reply(
        fields: &[&[u8]],
        send: impl FnOnce(String) -> HttpResponse,
    ) -> HttpResponse {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        thread::scope(|scope| {
            scope.spawn(|| {
                let mut stream = accept(&listener);
                let mut lines = BufReader::new(&stream).lines();
                assert!(lines.next().unwrap().unwrap().starts_with("GET "));
                while !lines.next().unwrap().unwrap().is_empty() {}
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Other: \x80\r\n",
                    )
                    .unwrap();
                for value in fields {
                    stream.write_all(b"Cache-Control: ").unwrap();
                    stream.write_all(value).unwrap();
                    stream.write_all(b"\r\n").unwrap();
                }
                stream.write_all(b"Content-Length: 2\r\n\r\n{}").unwrap();
            });
            send(origin)
        })
    }

    /// The peer sees the cancelled connection close before serving the
    /// next call. Even with the total timer removed, the stream ends.
    pub(crate) fn exercise<F, C>(
        connect: C,
        wait: Duration,
        budget: Duration,
        stalled: &str,
        expired: &str,
    ) where
        C: FnOnce(String) -> F,
        F: Fn() -> Result<HttpResponse, String>,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let send = connect(format!("http://{}", listener.local_addr().unwrap()));
        FAIL_NEXT_BUILD.set(true);
        assert_eq!(send().unwrap_err(), "local HTTP runtime unavailable");
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let peer = thread::spawn(move || {
            let mut requests = Vec::new();
            for index in 0..4 {
                let mut stream = accept(&listener);
                let mut lines = BufReader::new(&stream).lines();
                requests.push(lines.next().unwrap().unwrap());
                while !lines.next().unwrap().unwrap().is_empty() {}
                if index == 0 || index == 3 {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .unwrap();
                    continue;
                }
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\na")
                    .unwrap();
                // A pause distinguishes the read timeout from the absolute
                // budget. The next response makes progress every 250 ms.
                let pause = if index == 1 {
                    wait + Duration::from_secs(2)
                } else {
                    Duration::from_millis(250)
                };
                stream.set_read_timeout(Some(pause)).unwrap();
                let mut sent = 1;
                loop {
                    match stream.read(&mut [0]) {
                        Ok(0) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                            ) =>
                        {
                            if index == 1 {
                                panic!("response was not cancelled");
                            }
                            if let Err(e) = stream.write_all(b"x") {
                                assert!(matches!(
                                    e.kind(),
                                    std::io::ErrorKind::BrokenPipe
                                        | std::io::ErrorKind::ConnectionReset
                                ));
                                break;
                            }
                            sent += 1;
                            if sent == 100 {
                                break;
                            }
                        }
                        result => panic!("unexpected peer result: {result:?}"),
                    }
                }
                if index == 2 {
                    assert!((5..100).contains(&sent));
                }
            }
            assert!(listener.accept().is_err());
            requests
        });
        assert_eq!(send().unwrap().body, b"ok");
        for (limit, message) in [(wait, stalled), (budget, expired)] {
            let start = Instant::now();
            let error = send().unwrap_err();
            let elapsed = start.elapsed();
            assert_eq!(error, message);
            assert!(
                elapsed >= limit && elapsed < limit + Duration::from_secs(2),
                "{elapsed:?}"
            );
        }
        assert_eq!(send().unwrap().body, b"ok");
        let calls = peer.join().unwrap();
        assert_eq!(calls.len(), 4);
        assert!(calls.iter().all(|request| request == &calls[0]));
    }
}
