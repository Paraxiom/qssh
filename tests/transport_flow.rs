//! The transport's own guarantees under protocol 0.5, on a pair of
//! transports joined by a real TCP connection:
//!
//! - a channel's data waits for room, and other channels pass meanwhile;
//! - a peer that sends more than a channel's window allows is cut off;
//! - data for a closed channel goes nowhere and is no error;
//! - a reader that is dropped while it waits loses nothing, and a sender
//!   that is dropped while it waits does not cut a frame. Until 0.7.0
//!   either left the connection in the middle of a frame: everything after
//!   it was unreadable.

use qssh::crypto::SymmetricCrypto;
use qssh::transport::flow::CHANNEL_WINDOW;
use qssh::transport::{initial_epoch_secret, ChannelMessage, Message, Transport};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

async fn pair() -> (Transport, Transport) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted, connected) = tokio::join!(
        async { listener.accept().await.unwrap().0 },
        TcpStream::connect(addr)
    );
    let connected = connected.unwrap();
    let cw = [0x11u8; 32];
    let sw = [0x22u8; 32];
    let client = Transport::new_bidirectional(
        connected,
        SymmetricCrypto::from_shared_secret(&cw).unwrap(),
        SymmetricCrypto::from_shared_secret(&sw).unwrap(),
    );
    let server = Transport::new_bidirectional(
        accepted,
        SymmetricCrypto::from_shared_secret(&sw).unwrap(),
        SymmetricCrypto::from_shared_secret(&cw).unwrap(),
    );
    let epoch = initial_epoch_secret(&cw, &sw);
    client.set_epoch_secret(epoch).await;
    server.set_epoch_secret(epoch).await;
    (client, server)
}

fn data(channel_id: u32, data: Vec<u8>) -> Message {
    Message::Channel(ChannelMessage::Data { channel_id, data })
}

/// The bytes of message `n`: its number, then a filling that depends on it.
fn filling(n: u32, len: usize) -> Vec<u8> {
    let mut bytes = n.to_be_bytes().to_vec();
    bytes.extend((0..len).map(|i| (i as u32).wrapping_mul(31).wrapping_add(n) as u8));
    bytes
}

async fn next_data(t: &Transport, limit: Duration) -> Option<(u32, Vec<u8>)> {
    match timeout(limit, t.receive_message::<Message>()).await {
        Ok(Ok(Message::Channel(ChannelMessage::Data { channel_id, data }))) => Some((channel_id, data)),
        Ok(other) => panic!("expected data, got {:?}", other.map(|_| "another message")),
        Err(_) => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn data_waits_for_room_and_other_channels_pass() {
    let (a, b) = pair().await;
    // The room B gives back travels to A: something must read A's side, as
    // a session's reader does.
    let reading_a = keep_reading(a.clone());
    let window = CHANNEL_WINDOW as usize;
    // B takes channel 1's data by hand; A wants to send three windows.
    b.flow().give_back_by_hand(1);
    let sender = {
        let a = a.clone();
        tokio::spawn(async move {
            for n in 0..(3 * window / 16384) as u32 {
                a.send_message(&data(1, vec![n as u8; 16384])).await.unwrap();
            }
        })
    };

    // B reads without taking: exactly one window arrives, then nothing.
    let mut received = 0usize;
    while let Some((channel, bytes)) = next_data(&b, Duration::from_millis(700)).await {
        assert_eq!(channel, 1);
        received += bytes.len();
    }
    assert_eq!(received, window, "the sender did not stop at the window");
    assert!(!sender.is_finished());

    // Another channel passes meanwhile.
    a.send_message(&data(2, b"another channel".to_vec())).await.unwrap();
    assert_eq!(next_data(&b, Duration::from_secs(5)).await, Some((2, b"another channel".to_vec())));

    // B takes what it has: the rest follows, as it is taken.
    b.data_taken(1, received).await;
    while received < 3 * window {
        let (channel, bytes) = next_data(&b, Duration::from_secs(10)).await.expect("the sender did not go on");
        assert_eq!(channel, 1);
        received += bytes.len();
        b.data_taken(1, bytes.len()).await;
    }
    assert_eq!(received, 3 * window);
    timeout(Duration::from_secs(5), sender).await.expect("the sender never finished").unwrap();
    reading_a.abort();
}

/// Read one side and throw away what arrives, as a session's reader would
/// read it: the room the other side gives back is counted on the way.
fn keep_reading(t: Transport) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { while t.receive_message::<Message>().await.is_ok() {} })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_ignores_the_window_is_cut_off() {
    let (a, b) = pair().await;
    b.flow().give_back_by_hand(9);
    // A pretends it was given room it never was.
    a.flow().opened(9);
    a.flow().given(9, CHANNEL_WINDOW);
    let sender = {
        let a = a.clone();
        tokio::spawn(async move {
            for _ in 0..(2 * CHANNEL_WINDOW as usize / 16384) {
                if a.send_message(&data(9, vec![7u8; 16384])).await.is_err() {
                    break;
                }
            }
        })
    };
    let mut received = 0usize;
    let refused = loop {
        match timeout(Duration::from_secs(10), b.receive_message::<Message>()).await.expect("nothing came") {
            Ok(Message::Channel(ChannelMessage::Data { data, .. })) => received += data.len(),
            Ok(_) => {}
            Err(e) => break e.to_string(),
        }
    };
    assert_eq!(received, CHANNEL_WINDOW as usize, "data beyond the window was handed on");
    assert!(refused.contains("window"), "refused for another reason: {refused}");
    sender.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn data_for_a_closed_channel_goes_nowhere_and_is_no_error() {
    let (a, b) = pair().await;
    a.send_message(&data(5, b"before".to_vec())).await.unwrap();
    assert_eq!(next_data(&b, Duration::from_secs(5)).await, Some((5, b"before".to_vec())));
    // B closes the channel; A, which has not read that yet, still sends.
    b.send_message(&Message::Channel(ChannelMessage::Close { channel_id: 5 })).await.unwrap();
    a.send_message(&data(5, b"crossing the close".to_vec())).await.unwrap();
    a.send_message(&data(6, b"after".to_vec())).await.unwrap();
    // B is handed nothing more for channel 5.
    assert_eq!(next_data(&b, Duration::from_secs(5)).await, Some((6, b"after".to_vec())));
    // A reads the close: from then on its data for 5 is dropped, quietly.
    assert!(matches!(
        timeout(Duration::from_secs(5), a.receive_message::<Message>()).await,
        Ok(Ok(Message::Channel(ChannelMessage::Close { channel_id: 5 })))
    ));
    a.send_message(&data(5, vec![1u8; 3 * CHANNEL_WINDOW as usize])).await.unwrap();
    a.send_message(&data(6, b"last".to_vec())).await.unwrap();
    assert_eq!(next_data(&b, Duration::from_secs(5)).await, Some((6, b"last".to_vec())));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_is_dropped_while_it_waits_loses_nothing() {
    let (a, b) = pair().await;
    let reading_a = keep_reading(a.clone());
    let count = 120u32;
    let len = 300_000usize;
    let sender = {
        let a = a.clone();
        tokio::spawn(async move {
            for n in 0..count {
                a.send_message(&data(1, filling(n, len))).await.unwrap();
            }
        })
    };
    // B gives up its read again and again: each read is given two turns
    // and dropped if the message is not whole by then, which for messages
    // of 300 kB is most of the time. (Each message arrives as one: under
    // half a window, it is never sent in pieces.)
    let mut next = 0u32;
    let mut given_up = 0u32;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while next < count {
        assert!(std::time::Instant::now() < deadline, "only {next} of {count} messages arrived");
        let attempt = tokio::select! {
            biased;
            received = b.receive_message::<Message>() => Some(received),
            _ = tokio::task::yield_now() => None,
        };
        match attempt {
            None => given_up += 1,
            Some(Ok(Message::Channel(ChannelMessage::Data { channel_id: 1, data }))) => {
                assert!(data == filling(next, len), "message {next} is not what was sent");
                next += 1;
            }
            Some(Ok(_)) => panic!("an unexpected message"),
            Some(Err(e)) => panic!("after {next} messages and {given_up} reads given up, the connection is unreadable: {e}"),
        }
    }
    assert!(given_up > 20, "the test gave up only {given_up} reads: it proves nothing");
    sender.await.unwrap();
    reading_a.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sender_that_is_dropped_while_it_waits_does_not_cut_a_frame() {
    let (a, b) = pair().await;
    // Forty messages of 600 kB, each on a channel of its own (so that no
    // window stops them): far more than the connection takes while nobody
    // reads. Each send is given up after a few milliseconds.
    let count = 40u32;
    let len = 600_000usize;
    let mut given_up = 0u32;
    for n in 0..count {
        let message = data(100 + n, filling(n, len));
        if timeout(Duration::from_millis(5), a.send_message(&message)).await.is_err() {
            given_up += 1;
        }
    }
    assert!(given_up > 5, "only {given_up} sends had to wait: the test proves nothing");
    // Now B reads. Every message arrives whole, the given-up ones too (a
    // send that was given up is still carried to its end), and then one
    // sent in the ordinary way.
    let last = {
        let a = a.clone();
        tokio::spawn(async move { a.send_message(&data(7, b"the last one".to_vec())).await })
    };
    let mut seen = vec![false; count as usize];
    loop {
        match timeout(Duration::from_secs(20), b.receive_message::<Message>()).await {
            Ok(Ok(Message::Channel(ChannelMessage::Data { channel_id: 7, data }))) => {
                assert_eq!(data, b"the last one");
                break;
            }
            Ok(Ok(Message::Channel(ChannelMessage::Data { channel_id, data }))) => {
                let n = channel_id - 100;
                assert!(data == filling(n, len), "message {n} arrived damaged");
                assert!(!seen[n as usize], "message {n} arrived twice");
                seen[n as usize] = true;
            }
            Ok(Ok(_)) => panic!("an unexpected message"),
            Ok(Err(e)) => panic!("the connection is unreadable after sends were given up: {e}"),
            Err(_) => panic!("nothing more arrives: {} of {count} messages seen", seen.iter().filter(|s| **s).count()),
        }
    }
    assert!(seen.iter().all(|s| *s), "some messages never arrived");
    last.await.unwrap().unwrap();
}
