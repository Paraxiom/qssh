//! The web client behind qssh's few outgoing requests: a random number endpoint, the
//! guard's judge, and the key manager under the `qkd` feature.
//!
//! By default this build speaks plain http only and carries no TLS library at all. The
//! `https` feature adds TLS written in Rust: rustls with the RustCrypto provider. That
//! provider is a pre-release and its authors say it is not for production, which is why
//! it is something one asks for and not something one gets.
//!
//! None of this touches the qssh protocol, which does its own key exchange and
//! encryption.

/// Whether this build can make https requests.
pub const HTTPS: bool = cfg!(feature = "https");

/// A client builder for requests to no particular address, with the TLS
/// provider in place when the build has one. It follows no redirect and
/// uses no proxy; see [`client_builder_for`].
pub fn client_builder() -> reqwest::ClientBuilder {
    builder().no_proxy()
}

/// No redirect is followed; the proxy is the caller's business.
fn builder() -> reqwest::ClientBuilder {
    #[cfg(feature = "https")]
    {
        // An error here means a provider is already installed for this process, by an
        // earlier call or by the program qssh is a library of. That one stays.
        let _ = rustls_rustcrypto::provider().install_default();
    }
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
}

/// A client builder for requests to `endpoint`.
///
/// What is sent goes to the address that was given and nowhere else:
/// - no redirect is followed. reqwest follows up to ten by default and
///   sends the body of a request again to wherever a 307 or 308 points,
///   another machine or plain http included. The guard checks where its
///   judge is (`JudgeOffMachine`) and that check is about the address in
///   its settings: whoever answers there must not be able to move the
///   log lines elsewhere;
/// - a request to this machine (`localhost` or a loopback address, what
///   the guard calls on this machine) uses no proxy, whatever
///   `HTTP_PROXY` or `ALL_PROXY` say: with one, a request "to this
///   machine" goes to the proxy.
///
/// A request to another machine uses the proxy the environment names, as
/// reqwest reads it (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`):
/// where the only way out is a proxy, that is how the judge, the key
/// manager or the random number service is reached.
pub fn client_builder_for(endpoint: &str) -> reqwest::ClientBuilder {
    if crate::guard::endpoint_is_local(endpoint) {
        builder().no_proxy()
    } else {
        builder()
    }
}

/// Says whether this build can call `url`, and if it cannot, why.
pub fn check_url(url: &str) -> Result<(), String> {
    if url.starts_with("http://") {
        return Ok(());
    }
    if url.starts_with("https://") {
        if HTTPS {
            return Ok(());
        }
        return Err(format!(
            "{url:?} is an https address and this build of qssh has no TLS: build it with \
             `--features https`, or give an http address"
        ));
    }
    Err(format!("{url:?} is neither an http nor an https address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_always_accepted_and_other_schemes_never() {
        assert!(check_url("http://127.0.0.1:11434").is_ok());
        assert!(check_url("ftp://example.com").is_err());
        assert!(check_url("127.0.0.1:11434").is_err());
        assert!(check_url("").is_err());
    }

    #[test]
    fn https_is_accepted_only_by_a_build_that_has_tls() {
        let answer = check_url("https://example.com");
        if HTTPS {
            assert!(answer.is_ok());
        } else {
            let why = answer.unwrap_err();
            assert!(why.contains("--features https"), "{why}");
        }
    }

    #[tokio::test]
    async fn a_client_is_built_and_an_unreachable_address_is_an_error_not_a_panic() {
        let client = client_builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .expect("a client");
        // Port 9 on this machine: nothing listens there.
        assert!(client.get("http://127.0.0.1:9/").send().await.is_err());
        let https = client.get("https://127.0.0.1:9/").send().await;
        assert!(https.is_err());
    }

    /// One real TLS handshake, certificate check included, against a public site.
    /// Needs the internet, so it runs only when asked for:
    /// `cargo test --features https --lib http:: -- --ignored`
    #[cfg(feature = "https")]
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn a_real_https_site_answers_and_a_wrong_name_is_refused() {
        let client = client_builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .expect("a client");
        let answer = client
            .get("https://www.rust-lang.org/")
            .send()
            .await
            .expect("a TLS handshake and an answer");
        // The site may answer with a redirect, which is not followed (0.8.0):
        // an answer of either kind shows the handshake and the request.
        assert!(
            answer.status().is_success() || answer.status().is_redirection(),
            "{}",
            answer.status()
        );
        // The same server asked for under a name its certificate does not carry.
        // And the refusals must be about the certificate, not a failed connection.
        for bad in ["https://wrong.host.badssl.com/", "https://expired.badssl.com/"] {
            let refusal = client.get(bad).send().await.expect_err(bad);
            let why = format!("{refusal:?}");
            assert!(why.contains("InvalidCertificate"), "{bad}: {why}");
        }
    }
}
