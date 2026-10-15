//! Key exchange negotiation must never fall back to `FalconSignedShares`,
//! which derives the session key from values sent in cleartext
//! (GHSA-66xq-97p6-gr6h). Neither side may offer, select or accept it, the
//! server has no fallback when nothing matches, and each side refuses a
//! protocol version or a selection it did not offer.
//!
//! The peer on the other end is driven by hand, frame by frame.

use qssh::crypto::PqKeyExchange;
use qssh::handshake::{ClientHandshake, ServerHandshake};
use qssh::transport::{ClientHelloMessage, Message, ServerHelloMessage, PROTOCOL_VERSION};
use qssh::{KexAlgorithm, PqAlgorithm, QsshConfig};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn write_msg(stream: &mut TcpStream, msg: &Message) {
    let data = bincode::serialize(msg).unwrap();
    stream.write_all(&(data.len() as u32).to_be_bytes()).await.unwrap();
    stream.write_all(&data).await.unwrap();
    stream.flush().await.unwrap();
}

/// Next handshake frame, or None if the peer closed the connection. A peer
/// that neither answers nor closes within 120 s fails the test: a timeout
/// must never pass for a refusal (debug-build key generation is slow).
async fn read_msg(stream: &mut TcpStream) -> Option<Message> {
    let read = async {
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).await.ok()?;
        let mut data = vec![0u8; u32::from_be_bytes(len) as usize];
        stream.read_exact(&mut data).await.ok()?;
        Some(bincode::deserialize::<Message>(&data).expect("undecodable frame"))
    };
    tokio::time::timeout(Duration::from_secs(120), read)
        .await
        .expect("peer neither answered nor closed the connection")
}

fn client_hello(version: (u8, u8), kex_algorithms: Vec<KexAlgorithm>) -> Message {
    Message::ClientHello(ClientHelloMessage {
        version,
        random: [7u8; 32],
        kex_algorithms,
        sig_algorithms: vec![PqAlgorithm::SphincsPlus],
        ciphers: vec!["aes256-gcm".to_string()],
        qkd_capable: false,
        extensions: vec![],
    })
}

/// Send one ClientHello to a real server; return its answer and whether the
/// server-side handshake ended in an error.
async fn server_answer(hello: Message) -> (Option<Message>, bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        ServerHandshake::new(stream, PqKeyExchange::new().unwrap())
            .perform()
            .await
            .is_err()
    });
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_msg(&mut stream, &hello).await;
    let answer = read_msg(&mut stream).await;
    drop(stream);
    let server_failed = tokio::time::timeout(Duration::from_secs(120), server)
        .await
        .expect("server handshake did not finish")
        .unwrap();
    (answer, server_failed)
}

fn is_server_hello(msg: &Option<Message>) -> bool {
    matches!(msg, Some(Message::ServerHello(_)))
}

/// Short description of an answer, for assertion messages.
fn describe(msg: &Option<Message>) -> String {
    match msg {
        Some(Message::ServerHello(h)) => format!("ServerHello selecting {:?}", h.selected_kex),
        Some(Message::Disconnect(d)) => format!("Disconnect({})", d.description),
        Some(_) => "another message".to_string(),
        None => "connection closed".to_string(),
    }
}

#[tokio::test]
async fn server_refuses_a_falcon_signed_shares_only_offer() {
    let (answer, failed) =
        server_answer(client_hello(PROTOCOL_VERSION, vec![KexAlgorithm::FalconSignedShares])).await;
    assert!(!is_server_hello(&answer), "server answered: {}", describe(&answer));
    assert!(failed);
}

#[tokio::test]
async fn server_has_no_fallback_when_nothing_matches() {
    let (answer, failed) = server_answer(client_hello(PROTOCOL_VERSION, vec![])).await;
    assert!(!is_server_hello(&answer), "server fell back to a default: {}", describe(&answer));
    assert!(failed);
}

#[tokio::test]
async fn server_refuses_another_protocol_version() {
    let old = (PROTOCOL_VERSION.0, PROTOCOL_VERSION.1.wrapping_sub(1));
    let (answer, failed) = server_answer(client_hello(old, vec![KexAlgorithm::MlKem1024])).await;
    assert!(!is_server_hello(&answer), "server accepted protocol {:?}: {}", old, describe(&answer));
    assert!(failed);
}

/// Run a client against a hand-driven server. `respond` gets the
/// ClientHello and returns the ServerHello to send (None: close instead).
/// Returns the ClientHello, whether the client sent anything after the
/// ServerHello, and the client's result.
async fn drive_client<F>(config: QsshConfig, respond: F) -> (Option<ClientHelloMessage>, bool, bool)
where
    F: FnOnce(&ClientHelloMessage) -> Option<Message> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let fake_server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let hello = match read_msg(&mut stream).await {
            Some(Message::ClientHello(h)) => h,
            _ => return (None, false),
        };
        let reply = respond(&hello);
        let mut client_continued = false;
        if let Some(reply) = reply {
            write_msg(&mut stream, &reply).await;
            client_continued = read_msg(&mut stream).await.is_some();
        }
        (Some(hello), client_continued)
    });
    // The client runs in its own task: a spawned future lives on the heap,
    // whereas the test body's future is pinned on the test thread's stack,
    // and post-quantum key generation in a debug build needs that room.
    let client = tokio::spawn(async move {
        let stream = TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(120),
            ClientHandshake::new(&config, stream).perform(),
        )
        .await
        .expect("client handshake did not finish")
        .is_ok()
    });
    let client_ok = client.await.unwrap();
    let (hello, continued) = fake_server.await.unwrap();
    (hello, continued, client_ok)
}

fn config(kex: KexAlgorithm) -> QsshConfig {
    QsshConfig {
        kex_algorithm: kex,
        // Never reached by these tests (the client refuses earlier); set so
        // that nothing under the real $HOME is ever touched.
        known_hosts_file: Some(std::env::temp_dir().join("qssh-kex-downgrade-known_hosts")),
        ..QsshConfig::default()
    }
}

/// A ServerHello selecting `kex`, complete enough that a client willing to
/// run that exchange would carry on.
fn server_hello_selecting(kex: KexAlgorithm) -> Message {
    let server = PqKeyExchange::new().unwrap();
    let ek = qssh::crypto::MlKem1024KeyPair::generate().unwrap().encapsulation_key().to_vec();
    Message::ServerHello(ServerHelloMessage {
        version: PROTOCOL_VERSION,
        random: [9u8; 32],
        selected_kex: kex,
        selected_cipher: "aes256-gcm".to_string(),
        host_key_algorithm: PqAlgorithm::Falcon512,
        host_public_key: server.falcon_pk.clone(),
        mlkem_encapsulation_key: Some(ek),
        x25519_public_key: None,
        qkd_endpoint: None,
        extensions: vec![],
    })
}

#[tokio::test]
async fn client_never_offers_falcon_signed_shares() {
    for kex in [KexAlgorithm::MlKem1024, KexAlgorithm::MlKem768] {
        let (hello, _, _) = drive_client(config(kex), |_| None).await;
        let hello = hello.expect("client sent no ClientHello");
        assert!(
            !hello.kex_algorithms.contains(&KexAlgorithm::FalconSignedShares),
            "client offered FalconSignedShares: {:?}",
            hello.kex_algorithms
        );
        assert_eq!(hello.kex_algorithms[0], kex);
    }
}

#[tokio::test]
async fn client_refuses_a_falcon_signed_shares_selection() {
    let reply = server_hello_selecting(KexAlgorithm::FalconSignedShares);
    let (_, continued, ok) = drive_client(config(KexAlgorithm::MlKem1024), move |_| Some(reply)).await;
    assert!(!continued, "client ran the FalconSignedShares exchange");
    assert!(!ok);
}

#[tokio::test]
async fn client_refuses_a_selection_it_did_not_offer() {
    let reply = server_hello_selecting(KexAlgorithm::MlKem1024);
    let (hello, continued, ok) = drive_client(config(KexAlgorithm::MlKem768), move |_| Some(reply)).await;
    assert!(!hello.unwrap().kex_algorithms.contains(&KexAlgorithm::MlKem1024));
    assert!(!continued, "client accepted an algorithm it did not offer");
    assert!(!ok);
}

#[tokio::test]
async fn client_refuses_falcon_signed_shares_in_its_own_configuration() {
    let reply = server_hello_selecting(KexAlgorithm::FalconSignedShares);
    let (hello, _, ok) =
        drive_client(config(KexAlgorithm::FalconSignedShares), move |_| Some(reply)).await;
    assert!(hello.is_none(), "client started a handshake configured for FalconSignedShares");
    assert!(!ok);
}
