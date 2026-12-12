//! Exhaustive unit tests for QSSH Agent
//! This module contains comprehensive tests to ensure no shortcuts or TODOs

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::super::*;
    use tempfile::TempDir;
    use tokio::time::{timeout, Duration};
    use fn_dsa::KeyPairGenerator as _;
    use signature::Keypair as _;

    /// A client sends nothing to a socket that another account serves:
    /// the user's own agent, or root's (a forwarded agent under a root
    /// daemon), and nobody else's.
    #[test]
    fn only_the_user_or_root_may_serve_the_users_agent() {
        assert!(may_serve_an_agent(1000, 1000));
        assert!(may_serve_an_agent(0, 1000));
        assert!(!may_serve_an_agent(1001, 1000));
        assert!(!may_serve_an_agent(1000, 0));
    }

    /// Among one's own processes the check lets the conversation through.
    #[tokio::test]
    async fn a_socket_of_ones_own_is_accepted_and_a_file_is_not_replaced() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("own.sock");
        let listener = bind_socket(&socket_path).unwrap();
        let agent = QsshAgent::new(socket_path.clone());
        let serving = tokio::spawn(async move { agent.serve(listener).await });
        let client = AgentClient::with_socket(socket_path.clone());
        assert!(client.list_keys().await.unwrap().is_empty());
        serving.abort();

        let file = temp_dir.path().join("a-file");
        std::fs::write(&file, "kept").unwrap();
        let refused = bind_socket(&file).unwrap_err().to_string();
        assert!(refused.contains("not a socket of yours"), "{refused}");
        assert_eq!(std::fs::read(&file).unwrap(), b"kept");
    }

    /// Test agent creation and initialization
    #[tokio::test]
    async fn test_agent_creation() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path.clone());

        assert_eq!(agent.socket_path, socket_path);
        assert_eq!(agent.max_keys, 100);
        assert!(agent.keys.read().await.is_empty());
        assert!(agent.lock_passphrase.read().await.is_none());
    }

    /// What anyone who reaches the socket can ask, the far end of a
    /// forwarded agent included. Until 0.8.0 a second `Lock` replaced the
    /// passphrase: lock with your own, unlock with your own.
    #[tokio::test]
    async fn a_locked_agent_is_not_locked_again_with_another_passphrase() {
        let keys = Arc::new(RwLock::new(HashMap::new()));
        let lock = Arc::new(RwLock::new(None));
        let owners = || "the owner's".to_string();
        let mine = || "mine".to_string();

        let answer = handle_request(AgentMessage::Lock { passphrase: owners() }, &keys, &lock).await.unwrap();
        assert!(matches!(answer, AgentMessage::Locked));
        let answer = handle_request(AgentMessage::Lock { passphrase: mine() }, &keys, &lock).await.unwrap();
        assert!(matches!(answer, AgentMessage::Error(_)), "a locked agent was locked again");
        let answer = handle_request(AgentMessage::Unlock { passphrase: mine() }, &keys, &lock).await.unwrap();
        assert!(matches!(answer, AgentMessage::Error(_)), "unlocked with a passphrase that is not the owner's");
        assert!(lock.read().await.is_some());
        let answer = handle_request(AgentMessage::Unlock { passphrase: owners() }, &keys, &lock).await.unwrap();
        assert!(matches!(answer, AgentMessage::Unlocked));
    }

    /// Until 0.8.0 the agent used whatever directory was there for its
    /// socket, and its default is a predictable name in `/tmp`.
    #[tokio::test]
    async fn the_agent_does_not_put_its_socket_where_others_could_replace_it() {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = TempDir::new().unwrap();

        // A directory that everyone may write (and that is not sticky).
        let open = temp_dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let agent = QsshAgent::new(open.join("agent.sock"));
        let started = timeout(Duration::from_millis(500), agent.start()).await;
        assert!(matches!(started, Ok(Err(_))), "the agent serves from a directory anyone may write");
        assert!(!open.join("agent.sock").exists());

        // A directory that is not there is made for the owner alone, and
        // the agent serves (until this test stops waiting).
        let own = temp_dir.path().join("own");
        let agent = QsshAgent::new(own.join("agent.sock"));
        assert!(timeout(Duration::from_millis(300), agent.start()).await.is_err());
        assert_eq!(std::fs::metadata(&own).unwrap().permissions().mode() & 0o777, 0o700);

        // Named through a link of one's own, that directory is still one's own.
        let link = temp_dir.path().join("link");
        std::os::unix::fs::symlink(&own, &link).unwrap();
        assert!(prepare_socket_directory(&link.join("agent.sock")).is_ok());
        // Through a link to the open one it is as open as before.
        let to_open = temp_dir.path().join("to-open");
        std::os::unix::fs::symlink(&open, &to_open).unwrap();
        assert!(prepare_socket_directory(&to_open.join("agent.sock")).is_err());

        // The agent's default directory is new each time and its owner's alone.
        let (one, other) = (new_socket_directory().unwrap(), new_socket_directory().unwrap());
        assert_ne!(one, other);
        for made in [one, other] {
            assert_eq!(std::fs::metadata(&made).unwrap().permissions().mode() & 0o777, 0o700);
            std::fs::remove_dir(&made).unwrap();
        }
    }

    /// Without `QSSH_AUTH_SOCK` there is no agent. Until 0.8.0 the client
    /// then tried `/tmp/qssh-agent-<its own process number>`.
    #[tokio::test]
    async fn without_the_variable_no_path_in_tmp_is_tried() {
        let client = AgentClient::with_socket(PathBuf::new());
        let refusal = client.connect().await.unwrap_err().to_string();
        assert!(refusal.contains("QSSH_AUTH_SOCK"), "{refusal}");
        if std::env::var_os("QSSH_AUTH_SOCK").is_none() {
            assert!(AgentClient::new().socket_path.as_os_str().is_empty());
        }
    }

    /// Test adding and retrieving keys
    #[tokio::test]
    async fn test_add_and_list_keys() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path);

        // Generate test keys
        let (private_key, public_key) = generate_test_falcon_keys();

        // Add key
        let result = agent.add_key(
            PqAlgorithm::Falcon512,
            private_key.clone(),
            public_key.clone(),
            "test@example.com".to_string(),
            None
        ).await;

        assert!(result.is_ok());

        // List keys
        let keys = agent.list_keys().await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].comment, "test@example.com");
        assert_eq!(keys[0].algorithm, PqAlgorithm::Falcon512);
    }

    /// Test key expiration
    #[tokio::test]
    async fn test_key_expiration() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path);

        let (private_key, public_key) = generate_test_falcon_keys();

        // Add key with 1 second lifetime
        agent.add_key(
            PqAlgorithm::Falcon512,
            private_key,
            public_key,
            "expiring@example.com".to_string(),
            Some(1)
        ).await.unwrap();

        // Key should exist immediately
        assert_eq!(agent.list_keys().await.unwrap().len(), 1);

        // Wait for expiration
        tokio::time::sleep(Duration::from_secs(2)).await;

        // Cleanup expired keys
        agent.cleanup_expired_keys().await;

        // Key should be gone
        assert_eq!(agent.list_keys().await.unwrap().len(), 0);
    }

    /// Test removing specific key
    #[tokio::test]
    async fn test_remove_key() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path);

        let (private_key1, public_key1) = generate_test_falcon_keys();
        let (private_key2, public_key2) = generate_test_falcon_keys();

        // Add two keys
        agent.add_key(
            PqAlgorithm::Falcon512,
            private_key1,
            public_key1.clone(),
            "key1@example.com".to_string(),
            None
        ).await.unwrap();

        agent.add_key(
            PqAlgorithm::Falcon512,
            private_key2,
            public_key2.clone(),
            "key2@example.com".to_string(),
            None
        ).await.unwrap();

        assert_eq!(agent.list_keys().await.unwrap().len(), 2);

        // Remove first key
        agent.remove_key(public_key1).await.unwrap();

        // Should have only one key left
        let keys = agent.list_keys().await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].comment, "key2@example.com");
    }

    /// Test removing all keys
    #[tokio::test]
    async fn test_remove_all_keys() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path);

        // Add multiple keys
        for i in 0..5 {
            let (private_key, public_key) = generate_test_falcon_keys();
            agent.add_key(
                PqAlgorithm::Falcon512,
                private_key,
                public_key,
                format!("key{}@example.com", i),
                None
            ).await.unwrap();
        }

        assert_eq!(agent.list_keys().await.unwrap().len(), 5);

        // Remove all
        agent.remove_all_keys().await.unwrap();

        assert_eq!(agent.list_keys().await.unwrap().len(), 0);
    }

    /// Test agent locking and unlocking
    #[tokio::test]
    async fn test_lock_unlock() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path);

        let (private_key, public_key) = generate_test_falcon_keys();

        // Add a key
        agent.add_key(
            PqAlgorithm::Falcon512,
            private_key.clone(),
            public_key.clone(),
            "test@example.com".to_string(),
            None
        ).await.unwrap();

        // Lock agent with test passphrase
        #[cfg(test)]
        const TEST_PASSPHRASE: &str = "test_passphrase_only_for_unit_tests";
        agent.lock(TEST_PASSPHRASE.to_string()).await.unwrap();

        // Operations should fail when locked
        assert!(agent.list_keys().await.is_err());
        assert!(agent.add_key(
            PqAlgorithm::Falcon512,
            private_key.clone(),
            public_key.clone(),
            "new@example.com".to_string(),
            None
        ).await.is_err());

        // Wrong passphrase should fail
        assert!(agent.unlock("wrong".to_string()).await.is_err());

        // Correct passphrase should work
        agent.unlock(TEST_PASSPHRASE.to_string()).await.unwrap();

        // Operations should work again
        assert!(agent.list_keys().await.is_ok());
    }

    /// Test signing with agent
    #[tokio::test]
    async fn test_sign_with_key() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path);

        let (private_key, public_key) = generate_test_falcon_keys();

        // Add key
        agent.add_key(
            PqAlgorithm::Falcon512,
            private_key,
            public_key.clone(),
            "signer@example.com".to_string(),
            None
        ).await.unwrap();

        // Sign data
        let data = b"Hello, quantum world!";
        let signature = agent.sign_with_key(public_key.clone(), data.to_vec()).await.unwrap();

        // Verify signature is not empty
        assert!(!signature.is_empty());

        // Test signing with non-existent key
        let (_, fake_public) = generate_test_falcon_keys();
        assert!(agent.sign_with_key(fake_public, data.to_vec()).await.is_err());
    }

    /// Test max keys limit
    #[tokio::test]
    async fn test_max_keys_limit() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let mut agent = QsshAgent::new(socket_path);
        agent.max_keys = 3; // Set low limit for testing

        // Add keys up to limit
        for i in 0..3 {
            let (private_key, public_key) = generate_test_falcon_keys();
            assert!(agent.add_key(
                PqAlgorithm::Falcon512,
                private_key,
                public_key,
                format!("key{}@example.com", i),
                None
            ).await.is_ok());
        }

        // Adding one more should fail
        let (private_key, public_key) = generate_test_falcon_keys();
        assert!(agent.add_key(
            PqAlgorithm::Falcon512,
            private_key,
            public_key,
            "overflow@example.com".to_string(),
            None
        ).await.is_err());
    }

    /// Test agent protocol message handling
    #[tokio::test]
    async fn test_protocol_messages() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path);

        // Test various message types
        let test_cases = vec![
            (AgentMessage::ListKeys, true),
            (AgentMessage::RemoveAllKeys, true),
            (AgentMessage::Lock { passphrase: "test".to_string() }, true),
            (AgentMessage::Unlock { passphrase: "test".to_string() }, true),
        ];

        for (message, should_succeed) in test_cases {
            let response = agent.handle_message(message).await;
            assert_eq!(response.is_ok(), should_succeed);
        }
    }

    /// Test concurrent operations
    #[tokio::test]
    async fn test_concurrent_operations() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = Arc::new(QsshAgent::new(socket_path));

        // Spawn multiple tasks that add keys concurrently
        let mut handles = vec![];

        for i in 0..10 {
            let agent_clone = agent.clone();
            let handle = tokio::spawn(async move {
                let (private_key, public_key) = generate_test_falcon_keys();
                agent_clone.add_key(
                    PqAlgorithm::Falcon512,
                    private_key,
                    public_key,
                    format!("concurrent{}@example.com", i),
                    None
                ).await
            });
            handles.push(handle);
        }

        // Wait for all to complete
        for handle in handles {
            assert!(handle.await.unwrap().is_ok());
        }

        // Should have all 10 keys
        assert_eq!(agent.list_keys().await.unwrap().len(), 10);
    }

    /// Test agent socket communication
    #[tokio::test]
    async fn test_socket_communication() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = Arc::new(QsshAgent::new(socket_path.clone()));

        // Start agent in background
        let agent_clone = agent.clone();
        let server_handle = tokio::spawn(async move {
            agent_clone.start().await
        });

        // Give server time to start
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Create client and test connection
        let client = AgentClient::with_socket(socket_path);

        // Test list keys
        let result = timeout(Duration::from_secs(1), client.list_keys()).await;
        assert!(result.is_ok());

        // Cleanup
        drop(client);
        server_handle.abort();
    }

    /// Test fingerprint generation
    #[tokio::test]
    async fn test_fingerprint_generation() {
        let (_, public_key) = generate_test_falcon_keys();
        let fingerprint1 = generate_fingerprint(&public_key);
        let fingerprint2 = generate_fingerprint(&public_key);

        // Same key should produce same fingerprint
        assert_eq!(fingerprint1, fingerprint2);

        // Different key should produce different fingerprint
        let (_, public_key2) = generate_test_falcon_keys();
        let fingerprint3 = generate_fingerprint(&public_key2);
        assert_ne!(fingerprint1, fingerprint3);
    }

    /// Test SPHINCS+ key operations
    #[tokio::test]
    async fn test_sphincs_keys() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("test.sock");
        let agent = QsshAgent::new(socket_path);

        let (private_key, public_key) = generate_test_sphincs_keys();

        // Add SPHINCS+ key
        let result = agent.add_key(
            PqAlgorithm::SphincsPlus,
            private_key,
            public_key.clone(),
            "sphincs@example.com".to_string(),
            None
        ).await;

        assert!(result.is_ok());

        // Verify it's listed correctly
        let keys = agent.list_keys().await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].algorithm, PqAlgorithm::SphincsPlus);
    }

    // Helper functions for testing
    fn generate_test_falcon_keys() -> (Vec<u8>, Vec<u8>) {
        let mut sk = vec![0u8; fn_dsa::sign_key_size(fn_dsa::FN_DSA_LOGN_512)];
        let mut pk = vec![0u8; fn_dsa::vrfy_key_size(fn_dsa::FN_DSA_LOGN_512)];
        fn_dsa::KeyPairGeneratorStandard::default()
            .keygen(fn_dsa::FN_DSA_LOGN_512, &mut aes_gcm::aead::OsRng, &mut sk, &mut pk);
        (sk, pk)
    }

    fn generate_test_sphincs_keys() -> (Vec<u8>, Vec<u8>) {
        let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::new(&mut aes_gcm::aead::OsRng);
        let pk = sk.verifying_key().clone();
        (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
    }

    fn generate_fingerprint(public_key: &[u8]) -> String {
        use sha2::{Sha256, Digest};
        use base64::Engine;
        let mut hasher = Sha256::new();
        hasher.update(public_key);
        let hash = hasher.finalize();
        format!("SHA256:{}", base64::engine::general_purpose::STANDARD.encode(hash))
    }
}