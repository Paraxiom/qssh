//! QSSH-Add - Add keys to QSSH agent

use clap::Parser;
use qssh::agent::{AgentClient, AgentMessage};
use qssh::PqAlgorithm;
use std::path::{Path, PathBuf};
use tokio::fs;

#[derive(Parser, Debug)]
#[clap(name = "qssh-add")]
#[clap(about = "Add post-quantum SSH keys to QSSH agent")]
struct Args {
    /// Key file to add (default: ~/.qssh/id_qssh)
    key_file: Option<PathBuf>,

    /// List keys in agent
    #[clap(short = 'l', long)]
    list: bool,

    /// Delete all keys from agent
    #[clap(short = 'D', long)]
    delete_all: bool,

    /// Delete specific key
    #[clap(short = 'd', long)]
    delete: Option<PathBuf>,

    /// Key lifetime in seconds (0 = forever)
    #[clap(short = 't', long)]
    lifetime: Option<u32>,

    /// Lock agent with passphrase
    #[clap(short = 'x', long)]
    lock: bool,

    /// Unlock agent
    #[clap(short = 'X', long)]
    unlock: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Create agent client
    let client = AgentClient::new();

    // Handle operations
    if args.list {
        list_keys(&client).await;
    } else if args.delete_all {
        delete_all_keys(&client).await;
    } else if let Some(key_path) = args.delete {
        delete_key(&client, key_path).await;
    } else if args.lock {
        lock_agent(&client).await;
    } else if args.unlock {
        unlock_agent(&client).await;
    } else {
        // Add key
        let key_path = args.key_file.unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".qssh/id_qssh")
        });

        add_key(&client, key_path, args.lifetime).await;
    }
}

async fn list_keys(client: &AgentClient) {
    match client.list_keys().await {
        Ok(keys) => {
            if keys.is_empty() {
                println!("The agent has no identities.");
            } else {
                println!("The agent has {} key(s):", keys.len());
                for key in keys {
                    println!("{} {} {} ({:?})",
                        key.public_key.len() * 8,
                        key.fingerprint,
                        key.comment,
                        key.algorithm);
                }
            }
        }
        Err(e) => {
            eprintln!("Failed to list keys: {}", e);
            std::process::exit(1);
        }
    }
}

async fn delete_all_keys(client: &AgentClient) {
    match client.request(AgentMessage::RemoveAllKeys).await {
        Ok(AgentMessage::AllKeysRemoved) => {
            println!("All identities removed.");
        }
        Ok(AgentMessage::Error(e)) => {
            eprintln!("Failed to remove keys: {}", e);
            std::process::exit(1);
        }
        _ => {
            eprintln!("Unexpected response from agent");
            std::process::exit(1);
        }
    }
}

async fn delete_key(client: &AgentClient, key_path: PathBuf) {
    // Load public key
    let pubkey_path = public_path_of(&key_path);
    let pubkey_data = match fs::read_to_string(&pubkey_path).await {
        Ok(data) => data,
        Err(e) => {
            eprintln!("Failed to read public key {}: {}", pubkey_path.display(), e);
            std::process::exit(1);
        }
    };
    let public_key = match parse_public_line(&pubkey_data) {
        Ok((_, public_key, _)) => public_key,
        Err(e) => {
            eprintln!("{}: {}", pubkey_path.display(), e);
            std::process::exit(1);
        }
    };

    match client.request(AgentMessage::RemoveKey { public_key }).await {
        Ok(AgentMessage::KeyRemoved) => {
            println!("Identity removed: {}", key_path.display());
        }
        Ok(AgentMessage::Error(e)) => {
            eprintln!("Failed to remove key: {}", e);
            std::process::exit(1);
        }
        _ => {
            eprintln!("Unexpected response from agent");
            std::process::exit(1);
        }
    }
}

/// The public key file of a private key file, as `qssh-keygen` names it:
/// the same name with `.pub` added. (Until 0.8.1 the extension was
/// replaced instead: for `my.key` this program looked for `my.pub`, and
/// `qssh-keygen` had written `my.key.pub`.)
fn public_path_of(key_path: &Path) -> PathBuf {
    let mut name = key_path.as_os_str().to_os_string();
    name.push(".pub");
    PathBuf::from(name)
}

/// The public line that `qssh-keygen` writes: `qssh-falcon512 <base64>
/// <comment>`. Gives the algorithm, the key and the comment.
fn parse_public_line(text: &str) -> Result<(PqAlgorithm, Vec<u8>, String), String> {
    use base64::Engine;
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .ok_or("no public key in it")?;
    let mut parts = line.split_whitespace();
    let (Some(kind), Some(key)) = (parts.next(), parts.next()) else {
        return Err("not a public key line (`qssh-falcon512 <key> <comment>`)".into());
    };
    let algorithm = match kind {
        "qssh-falcon512" => PqAlgorithm::Falcon512,
        "qssh-sphincs+" => PqAlgorithm::SphincsPlus,
        other => return Err(format!("the agent holds no key of the kind `{other}`")),
    };
    let public_key = base64::engine::general_purpose::STANDARD
        .decode(key)
        .map_err(|e| format!("the public key does not decode: {e}"))?;
    Ok((algorithm, public_key, parts.collect::<Vec<_>>().join(" ")))
}

/// The private key in a file that `qssh-keygen` wrote: a
/// `-----BEGIN QSSH PRIVATE KEY-----` line, an `Algorithm:` line, the key
/// in base64, an `-----END` line. `algorithm` is what the public line
/// says; a file whose `Algorithm:` line says otherwise is refused.
///
/// Until 0.8.1 the kind of key was looked for as the word `FALCON` or
/// `SPHINCS` anywhere in this file, and the `Algorithm:` line was decoded
/// as part of the key. `qssh-keygen` writes `Falcon-512`: its Falcon keys
/// were "Unknown key type" and its SPHINCS+ keys did not decode. No key
/// that it wrote could be added.
fn parse_private_key(text: &str, algorithm: PqAlgorithm) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let mut lines = text.lines().map(str::trim);
    if !lines.by_ref().any(|line| line == "-----BEGIN QSSH PRIVATE KEY-----") {
        return Err("not a private key written by qssh-keygen (no BEGIN QSSH PRIVATE KEY line)".into());
    }
    let mut encoded = String::new();
    let mut ended = false;
    for line in lines {
        if line == "-----END QSSH PRIVATE KEY-----" {
            ended = true;
            break;
        }
        if let Some(named) = line.strip_prefix("Algorithm:") {
            // `qssh-keygen` writes the algorithm's full description; its
            // first word is enough to tell the kinds apart.
            let expected = match algorithm {
                PqAlgorithm::Falcon512 => "Falcon-512",
                PqAlgorithm::Falcon1024 => "Falcon-1024",
                PqAlgorithm::SphincsPlus => "SPHINCS+",
            };
            if !named.trim().starts_with(expected) {
                return Err(format!(
                    "it holds a key of the kind `{}`, and its public file one of the kind `{}`",
                    named.trim(),
                    expected
                ));
            }
        } else {
            encoded.push_str(line);
        }
    }
    if !ended {
        return Err("the private key is cut short (no END QSSH PRIVATE KEY line)".into());
    }
    let key = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .map_err(|e| format!("the private key does not decode: {e}"))?;
    if key.is_empty() {
        return Err("the private key is empty".into());
    }
    Ok(key)
}

async fn add_key(client: &AgentClient, key_path: PathBuf, lifetime: Option<u32>) {
    // The public file first: it says what kind of key this is.
    let pubkey_path = public_path_of(&key_path);
    let pubkey_data = match fs::read_to_string(&pubkey_path).await {
        Ok(data) => data,
        Err(e) => {
            eprintln!("Failed to read public key {}: {}", pubkey_path.display(), e);
            std::process::exit(1);
        }
    };
    let (algorithm, public_key, comment) = match parse_public_line(&pubkey_data) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("{}: {}", pubkey_path.display(), e);
            std::process::exit(1);
        }
    };

    let key_data = match fs::read_to_string(&key_path).await {
        Ok(data) => data,
        Err(e) => {
            eprintln!("Failed to read key {}: {}", key_path.display(), e);
            std::process::exit(1);
        }
    };
    let private_key = match parse_private_key(&key_data, algorithm) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("{}: {}", key_path.display(), e);
            std::process::exit(1);
        }
    };

    // Prompt for passphrase if key is encrypted
    // For now, assume unencrypted keys

    // Add to agent
    match client.add_key(algorithm, private_key, public_key, comment, lifetime).await {
        Ok(()) => {
            println!("Identity added: {}", key_path.display());
            if let Some(t) = lifetime {
                if t > 0 {
                    println!("Lifetime set to {} seconds", t);
                }
            }
        }
        Err(e) => {
            eprintln!("Failed to add key: {}", e);
            std::process::exit(1);
        }
    }
}

async fn lock_agent(client: &AgentClient) {
    eprint!("Enter lock passphrase: ");
    let passphrase = rpassword::read_password().unwrap();

    match client.request(AgentMessage::Lock { passphrase }).await {
        Ok(AgentMessage::Locked) => {
            println!("Agent locked.");
        }
        Ok(AgentMessage::Error(e)) => {
            eprintln!("Failed to lock agent: {}", e);
            std::process::exit(1);
        }
        _ => {
            eprintln!("Unexpected response from agent");
            std::process::exit(1);
        }
    }
}

async fn unlock_agent(client: &AgentClient) {
    eprint!("Enter lock passphrase: ");
    let passphrase = rpassword::read_password().unwrap();

    match client.request(AgentMessage::Unlock { passphrase }).await {
        Ok(AgentMessage::Unlocked) => {
            println!("Agent unlocked.");
        }
        Ok(AgentMessage::Error(e)) => {
            eprintln!("Failed to unlock agent: {}", e);
            std::process::exit(1);
        }
        _ => {
            eprintln!("Unexpected response from agent");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: &str = "qssh-falcon512 AAEC someone@host with spaces\n";

    fn private(algorithm: &str) -> String {
        format!("-----BEGIN QSSH PRIVATE KEY-----\nAlgorithm: {algorithm}\nAAEC\nAwQF\n-----END QSSH PRIVATE KEY-----\n")
    }

    #[test]
    fn the_files_that_qssh_keygen_writes_are_read() {
        let (algorithm, public_key, comment) = parse_public_line(PUBLIC).unwrap();
        assert_eq!(algorithm, PqAlgorithm::Falcon512);
        assert_eq!(public_key, [0, 1, 2]);
        assert_eq!(comment, "someone@host with spaces");
        // The line `qssh-keygen` writes, and the shorter one older files have.
        for line in [PqAlgorithm::Falcon512.to_string(), "Falcon-512".to_string()] {
            assert_eq!(parse_private_key(&private(&line), PqAlgorithm::Falcon512).unwrap(), [0, 1, 2, 3, 4, 5]);
        }
        let sphincs = private(&PqAlgorithm::SphincsPlus.to_string());
        assert_eq!(parse_private_key(&sphincs, PqAlgorithm::SphincsPlus).unwrap(), [0, 1, 2, 3, 4, 5]);
        assert_eq!(parse_public_line("qssh-sphincs+ AAEC\n").unwrap().0, PqAlgorithm::SphincsPlus);
    }

    #[test]
    fn files_that_do_not_go_together_or_are_cut_short_are_refused() {
        let falcon = private(&PqAlgorithm::Falcon512.to_string());
        assert!(parse_private_key(&falcon, PqAlgorithm::SphincsPlus).unwrap_err().contains("kind"));
        assert!(parse_private_key("AAEC\n", PqAlgorithm::Falcon512).is_err());
        let cut = falcon.replace("-----END QSSH PRIVATE KEY-----\n", "");
        assert!(parse_private_key(&cut, PqAlgorithm::Falcon512).unwrap_err().contains("cut short"));
        assert!(parse_public_line("ssh-ed25519 AAEC me\n").unwrap_err().contains("ssh-ed25519"));
        assert!(parse_public_line("\n").is_err());
    }

    #[test]
    fn the_public_file_is_named_as_qssh_keygen_names_it() {
        assert_eq!(public_path_of(Path::new("/k/id_qssh")), PathBuf::from("/k/id_qssh.pub"));
        assert_eq!(public_path_of(Path::new("/k/my.key")), PathBuf::from("/k/my.key.pub"));
    }
}
