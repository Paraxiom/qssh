//! What qssh sends in a web request goes to the address it was given, and
//! nowhere else.
//!
//! The guard sends lines of the daemon's log to its judge, and refuses a
//! judge on another machine unless its settings say `JudgeOffMachine yes`.
//! Until 0.8.0 the client behind it followed redirects (sending the lines
//! again to wherever a 307 pointed) and took a proxy from the environment
//! (sending a request "to this machine" to the proxy).
//!
//! One test: the proxy is read from the environment of the whole process.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const LINES: &str = "[2026-12-11T10:00:00Z INFO  qssh::server] User alice authenticated successfully";

/// Read one request (as much of it as comes within a moment).
async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&request).contains(LINES) {
        match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => request.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&request).into_owned()
}

/// A server that answers every request with `answer`, and reports each request.
async fn server(answer: String) -> (std::net::SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (seen, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let request = read_request(&mut stream).await;
            let _ = seen.send(request);
            let _ = stream.write_all(answer.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (address, requests)
}

#[tokio::test]
async fn a_request_goes_to_the_address_given_and_nowhere_else() {
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string();
    let (elsewhere, mut sent_elsewhere) = server(ok.clone()).await;
    let (proxy, mut sent_to_proxy) = server(ok).await;
    let (judge, mut sent_to_judge) = server(format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{elsewhere}/v1/chat/completions\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n"
    ))
    .await;

    // 1. Whoever answers at the judge's address says: send it elsewhere.
    let client = qssh::http::client_builder().timeout(Duration::from_secs(5)).build().unwrap();
    let answer = client.post(format!("http://{judge}/v1/chat/completions")).body(LINES).send().await;
    assert!(sent_to_judge.recv().await.unwrap().contains(LINES));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        sent_elsewhere.try_recv().is_err(),
        "the lines were sent again to the address a redirect named"
    );
    assert_eq!(answer.unwrap().status().as_u16(), 307, "the redirect is the answer");

    // 2. A proxy in the environment. (Set here, after the first client: the
    // one test of this process.)
    std::env::set_var("HTTP_PROXY", format!("http://{proxy}"));
    std::env::set_var("http_proxy", format!("http://{proxy}"));
    std::env::set_var("ALL_PROXY", format!("http://{proxy}"));
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");
    let client = qssh::http::client_builder().timeout(Duration::from_secs(5)).build().unwrap();
    let _ = client.post(format!("http://{judge}/v1/chat/completions")).body(LINES).send().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(sent_to_proxy.try_recv().is_err(), "a request to this machine was sent to the proxy");
    assert!(sent_to_judge.recv().await.unwrap().contains(LINES));
    // The same with the client for that address, by name too.
    for address in [format!("http://{judge}"), format!("http://localhost:{}", judge.port())] {
        let client = qssh::http::client_builder_for(&address).timeout(Duration::from_secs(5)).build().unwrap();
        let _ = client.post(format!("{address}/v1/chat/completions")).body(LINES).send().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(sent_to_proxy.try_recv().is_err(), "a request to {address} was sent to the proxy");
        assert!(sent_to_judge.recv().await.unwrap().contains(LINES));
    }

    // 3. Another machine is reached through the proxy the environment
    // names: where a proxy is the only way out there is no other way to
    // reach a judge that is elsewhere. (The name is one that does not
    // exist: without the proxy this request goes nowhere.)
    let elsewhere = "http://judge.example.invalid";
    let client = qssh::http::client_builder_for(elsewhere).timeout(Duration::from_secs(5)).build().unwrap();
    let _ = client.post(format!("{elsewhere}/v1/chat/completions")).body(LINES).send().await;
    let through_proxy = tokio::time::timeout(Duration::from_secs(5), sent_to_proxy.recv()).await;
    assert!(
        through_proxy.is_ok_and(|sent| sent.is_some_and(|sent| sent.contains(LINES))),
        "a request to another machine did not go through the proxy of the environment"
    );
}
