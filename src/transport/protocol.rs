//! QSSH protocol messages

use serde::{Serialize, Deserialize};
use crate::{PqAlgorithm, KexAlgorithm};

/// The current supported version of the QSSH protocol
/// Represented as a (Major, Minor) tuple (e.g., 0.1)
/// 0.2 (qssh 0.5.0): the in-band rekey moved to ML-KEM-1024 with a two-phase
/// key switch (`RekeyInit` / `RekeyReply` / `NewKeys`); 0.1 peers are refused.
/// 0.3 (qssh 0.6.0): the server is authenticated. It sends its persistent
/// host key in `ServerHello` and signs the session ID, which covers the whole
/// handshake transcript and the KEM secret (`HostAuth`); the client checks
/// the key against known_hosts. `FalconSignedShares` is gone. 0.2 peers are
/// refused.
/// 0.4: a command's streams are connected while it runs. What the client
/// sends as `Data` on the command's channel is its standard input (ended by
/// the client's `Eof`); its standard output comes back as `Data` and its
/// error output as `ExtendedData`, in chunks, as they are produced. A 0.3
/// peer does not know `ExtendedData` and gave a command no input: refused.
/// 0.5: flow control per channel (see `transport::flow`). Each side sends on
/// a channel only what its window allows and gives room back with
/// `WindowAdjust` as the data is taken. A 0.4 peer counts nothing and never
/// gives room back: it would stop after the first window, so it is refused.
pub const PROTOCOL_VERSION: (u8, u8) = (0, 5);

/// Protocol messages
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Message {
    /// Version exchange
    Version(VersionMessage),
    
    /// Client hello
    ClientHello(ClientHelloMessage),
    
    /// Server hello
    ServerHello(ServerHelloMessage),
    
    /// Key exchange
    KeyExchange(KeyExchangeMessage),
    
    /// Authentication
    Auth(AuthMessage),
    
    /// Channel operations
    Channel(ChannelMessage),
    
    /// Disconnect
    Disconnect(DisconnectMessage),
    
    /// Keepalive
    Ping(u64),
    Pong(u64),
    
    /// Legacy key rotation (protocol 0.1). Refused since 0.5.0: it derived the
    /// new keys from cleartext shares and switched both directions at once.
    Rekey(RekeyMessage),

    /// Global request (not channel-specific, e.g., remote port forwarding)
    GlobalRequest(GlobalRequestMessage),
    /// Global request success response
    GlobalRequestSuccess(GlobalRequestSuccessMessage),
    /// Global request failure
    GlobalRequestFailure,

    /// Rekey, phase 1 (initiator): a fresh ML-KEM-1024 encapsulation key,
    /// sent under the current keys.
    RekeyInit(RekeyInitMessage),
    /// Rekey, phase 2 (responder): the ciphertext encapsulated to that key,
    /// sent under the current keys and immediately followed by `NewKeys`.
    RekeyReply(RekeyReplyMessage),
    /// Rekey, phase 3 (both directions): the last frame under the old keys.
    /// Every frame after it, in that direction, is under the new epoch.
    NewKeys,

    /// Server authentication (protocol 0.3): the first frame under the new
    /// keys, from the server. The client sends nothing else before it has
    /// verified it.
    HostAuth(HostAuthMessage),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionMessage {
    pub version: (u8, u8),
    pub software: String,
    pub comments: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHelloMessage {
    pub version: (u8, u8),
    pub random: [u8; 32],
    /// Supported key exchange algorithms (ordered by preference)
    pub kex_algorithms: Vec<KexAlgorithm>,
    pub sig_algorithms: Vec<PqAlgorithm>,
    pub ciphers: Vec<String>,
    pub qkd_capable: bool,
    pub extensions: Vec<Extension>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHelloMessage {
    pub version: (u8, u8),
    pub random: [u8; 32],
    /// Selected key exchange algorithm
    pub selected_kex: KexAlgorithm,
    pub selected_cipher: String,
    /// Algorithm of the server's persistent host key (Falcon-512).
    pub host_key_algorithm: PqAlgorithm,
    /// The server's persistent host public key. The client checks it against
    /// known_hosts; the server proves it holds the key in `HostAuth`.
    pub host_public_key: Vec<u8>,
    /// ML-KEM encapsulation key (used for MlKem768/MlKem1024 KEX)
    #[serde(default)]
    pub mlkem_encapsulation_key: Option<Vec<u8>>,
    /// X25519 public key (used for Hybrid KEX)
    #[serde(default)]
    pub x25519_public_key: Option<Vec<u8>>,
    pub qkd_endpoint: Option<String>,
    pub extensions: Vec<Extension>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExchangeMessage {
    /// ML-KEM ciphertext (used for MlKem768/MlKem1024 KEX)
    #[serde(default)]
    pub mlkem_ciphertext: Option<Vec<u8>>,
    /// X25519 public key from client (used for Hybrid KEX)
    #[serde(default)]
    pub x25519_public_key: Option<Vec<u8>>,
    pub qkd_proof: Option<Vec<u8>>,
}

/// The server's host authentication (protocol 0.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostAuthMessage {
    /// Falcon-512 signature, with the host key named in `ServerHello`, over
    /// `"QSSH-HOST-AUTH-v1" || session_id`. The session ID hashes the
    /// ClientHello, ServerHello and KeyExchange frames exactly as sent, and
    /// the KEM shared secret.
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthMessage {
    pub username: String,
    pub auth_method: AuthMethod,
    pub signature: Vec<u8>,
    pub session_id: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthMethod {
    PublicKey {
        algorithm: PqAlgorithm,
        public_key: Vec<u8>,
    },
    Password {
        password_hash: Vec<u8>,
    },
    Certificate {
        /// Serialized SshCertificate (bincode)
        certificate_data: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChannelMessage {
    Open {
        channel_id: u32,
        channel_type: ChannelType,
        window_size: u32,
        max_packet_size: u32,
    },
    Accept {
        channel_id: u32,
        sender_channel: u32,
        window_size: u32,
        max_packet_size: u32,
    },
    Data {
        channel_id: u32,
        data: Vec<u8>,
    },
    WindowAdjust {
        channel_id: u32,
        bytes_to_add: u32,
    },
    Close {
        channel_id: u32,
    },
    Eof {
        channel_id: u32,
    },
    PtyRequest {
        channel_id: u32,
        term: String,
        width_chars: u32,
        height_chars: u32,
        width_pixels: u32,
        height_pixels: u32,
        modes: Vec<u8>,
    },
    ShellRequest {
        channel_id: u32,
    },
    ForwardRequest {
        channel_id: u32,
        remote_host: String,
        remote_port: u16,
    },
    ExecRequest {
        channel_id: u32,
        command: String,
    },
    X11Request {
        channel_id: u32,
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
    },
    SubsystemRequest {
        channel_id: u32,
        subsystem: String,
    },
    WindowChange {
        channel_id: u32,
        width_chars: u32,
        height_chars: u32,
        width_pixels: u32,
        height_pixels: u32,
    },
    /// Exit status from remote command (like SSH's exit-status request)
    ExitStatus {
        channel_id: u32,
        exit_code: u32,
    },
    /// Client requests agent forwarding on a session channel
    AgentForwardRequest {
        channel_id: u32,
    },
    /// Server acknowledges agent forwarding and provides the socket path
    AgentForwardSuccess {
        channel_id: u32,
        socket_path: String,
    },
    /// A command's error output (protocol 0.4). `Data` on the same channel
    /// is its standard output. Last in the list: the values before it keep
    /// their encoding.
    ExtendedData {
        channel_id: u32,
        data: Vec<u8>,
    },
    /// The server refuses a request made on this channel (a terminal, agent
    /// or display forwarding) and says why: the key's restrictions, most
    /// often. The session goes on without what was asked. Added after
    /// `ExtendedData`, in protocol 0.4, before any release of it.
    RequestFailure {
        channel_id: u32,
        /// What was asked: `pty`, `agent-forwarding` or `x11-forwarding`.
        request: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChannelType {
    Session,
    DirectTcpIp,
    ForwardedTcpIp,
    X11,
    /// Agent forwarding channel (carries agent protocol messages)
    AgentForward,
    DirectTcpip {
        host: String,
        port: u16,
        originator_host: String,
        originator_port: u16,
    },
    ForwardedTcpip {
        connected_host: String,
        connected_port: u16,
        originator_host: String,
        originator_port: u16,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisconnectMessage {
    pub reason_code: u32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RekeyInitMessage {
    /// ML-KEM-1024 encapsulation key (ephemeral, one per rotation).
    pub kem_ek: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RekeyReplyMessage {
    /// ML-KEM-1024 ciphertext for the initiator's encapsulation key.
    pub kem_ct: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RekeyMessage {
    pub new_falcon_public_key: Vec<u8>,
    pub new_key_share: Vec<u8>,
    pub new_key_share_signature: Vec<u8>,
    pub request_qkd: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Extension {
    MaxPacketSize(u32),
    NoDelay(bool),
    QkdRequired(bool),
    Custom(String, Vec<u8>),
}

/// Global request message (not tied to a channel)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalRequestMessage {
    pub request_type: GlobalRequestType,
    pub want_reply: bool,
}

/// Types of global requests
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GlobalRequestType {
    /// Request the server to listen on a port and forward connections back
    TcpipForward { bind_host: String, bind_port: u16 },
    /// Cancel a previously requested remote forward
    CancelTcpipForward { bind_host: String, bind_port: u16 },
}

/// Global request success response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalRequestSuccessMessage {
    /// Actual bound port (may differ from requested if client requested 0)
    pub bound_port: u16,
}

/// Disconnect reason codes
pub mod disconnect_reasons {
    /// The peer sent a message that violates the protocol state machine
    pub const PROTOCOL_ERROR: u32 = 1;
    /// The cryptographic handshake failed to verify.
    pub const KEY_EXCHANGE_FAILED: u32 = 2;
    /// The user provided invalid credentials or an untrusted certificate
    pub const AUTHENTICATION_FAILED: u32 = 3;
    pub const CONNECTION_LOST: u32 = 4;
    pub const BY_APPLICATION: u32 = 5;
    pub const TOO_MANY_CONNECTIONS: u32 = 6;
    pub const REKEY_REQUIRED: u32 = 7;
}