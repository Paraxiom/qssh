//! Integration tests for qssh-keygen binary
//!
//! Verifies CLI argument validation, classical algorithm rejection, and
//! quantum-safe key generation output format.
//!

use std::process::Command;

/// Helper to run qssh-keygen with given args and return (exit_code, stderr)
fn run_keygen(args: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_qssh-keygen"))
        .args(args)
        .output()
        .expect("failed to execute qssh-keygen");

    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (code, stderr)
}

#[test]
fn test_rsa_key_type_rejected() {
    let (code, stderr) = run_keygen(&["-t", "rsa", "-y", "-f", "/tmp/qssh_test_rsa_key"]);
    assert_eq!(code, 1, "RSA key generation should exit with code 1");
    assert!(
        stderr.contains("not quantum-safe"),
        "stderr should warn about non-quantum-safe algorithm, got: {}",
        stderr
    );
}

#[test]
fn test_ed25519_key_type_rejected() {
    let (code, stderr) = run_keygen(&["-t", "ed25519", "-y", "-f", "/tmp/qssh_test_ed25519_key"]);
    assert_eq!(code, 1, "Ed25519 key generation should exit with code 1");
    assert!(
        stderr.contains("not quantum-safe"),
        "stderr should warn about non-quantum-safe algorithm, got: {}",
        stderr
    );
}

#[test]
fn test_falcon512_key_generation_succeeds() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let key_path = tmp_dir.path().join("id_falcon");
    let key_path_str = key_path.to_str().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_qssh-keygen"))
        .args(["-t", "falcon512", "-y", "-f", key_path_str, "-C", "test@qssh"])
        .output()
        .expect("failed to execute qssh-keygen");

    assert!(
        output.status.success(),
        "Falcon512 keygen should succeed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Private key file should exist
    assert!(key_path.exists(), "Private key file should be created");
    // Public key file should exist
    let pub_path = tmp_dir.path().join("id_falcon.pub");
    assert!(pub_path.exists(), "Public key file should be created");

    // Public key should contain the algorithm identifier and comment
    let pub_contents = std::fs::read_to_string(&pub_path).unwrap();
    assert!(pub_contents.starts_with("qssh-falcon512 "), "Public key should start with algorithm");
    assert!(pub_contents.contains("test@qssh"), "Public key should contain the comment");
}

#[test]
fn test_sphincsplus_key_generation_succeeds() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let key_path = tmp_dir.path().join("id_sphincs");
    let key_path_str = key_path.to_str().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_qssh-keygen"))
        .args(["-t", "sphincs+", "-y", "-f", key_path_str, "-C", "test@qssh"])
        .output()
        .expect("failed to execute qssh-keygen");

    assert!(
        output.status.success(),
        "SPHINCS+ keygen should succeed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let pub_path = tmp_dir.path().join("id_sphincs.pub");
    assert!(pub_path.exists(), "Public key file should be created");

    let pub_contents = std::fs::read_to_string(&pub_path).unwrap();
    assert!(pub_contents.starts_with("qssh-sphincs+ "), "Public key should start with algorithm");
}

#[test]
fn test_private_key_permissions() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let key_path = tmp_dir.path().join("id_perms");
    let key_path_str = key_path.to_str().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_qssh-keygen"))
        .args(["-t", "falcon512", "-y", "-f", key_path_str])
        .output()
        .expect("failed to execute qssh-keygen");

    assert!(output.status.success());

    // Verify private key has 0600 permissions
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(&key_path).unwrap();
    let mode = metadata.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "Private key should have 0600 permissions, got {:o}", mode);
}

#[test]
fn test_private_key_format() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let key_path = tmp_dir.path().join("id_format");
    let key_path_str = key_path.to_str().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_qssh-keygen"))
        .args(["-t", "falcon512", "-y", "-f", key_path_str])
        .output()
        .expect("failed to execute qssh-keygen");

    assert!(output.status.success());

    let contents = std::fs::read_to_string(&key_path).unwrap();
    assert!(contents.starts_with("-----BEGIN QSSH PRIVATE KEY-----"));
    assert!(contents.contains("Algorithm: Falcon-512"));
    assert!(contents.trim_end().ends_with("-----END QSSH PRIVATE KEY-----"));
}

/// The private key goes into a file that is its owner's alone from the
/// moment it exists. Until 0.8.0 it was written first and restricted
/// afterwards, and a file that was already there was written into as it
/// was: whoever held it open read the new key.
#[test]
fn a_private_key_is_not_written_into_a_file_others_can_read() {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir = tempfile::TempDir::new().unwrap();
    let key_path = tmp_dir.path().join("id_falcon");
    // A file of that name that everyone may read, and someone who has it open.
    std::fs::write(&key_path, "nothing secret yet\n").unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut held_by_another = std::fs::File::open(&key_path).unwrap();

    let (code, stderr) = run_keygen(&["-t", "falcon512", "-y", "-f", key_path.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");

    let mut seen = String::new();
    held_by_another.seek(SeekFrom::Start(0)).unwrap();
    held_by_another.read_to_string(&mut seen).unwrap();
    assert!(!seen.contains("PRIVATE KEY"), "the key was written into the file that was open");
    assert!(std::fs::read_to_string(&key_path).unwrap().contains("PRIVATE KEY"));
    assert_eq!(std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);

    // A directory made for the key is its owner's alone.
    let new_dir = tmp_dir.path().join("made").join("for-keys");
    let (code, stderr) =
        run_keygen(&["-t", "falcon512", "-y", "-f", new_dir.join("id_falcon").to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(std::fs::metadata(&new_dir).unwrap().permissions().mode() & 0o777, 0o700);
}
