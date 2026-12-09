//! # Session opening
//!
//! The session-opening coroutines on the scripted host: the transports, the
//! STARTTLS upgrade, the cleartext-credential policy, the URL table.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod session {
    use alloc::{string::ToString, vec, vec::Vec};

    use io_free::{
        io::Io,
        net::{
            Handle,
            connect::{NetEndpoint, NetProfile},
        },
    };
    #[cfg(feature = "scram")]
    use io_managesieve::rfc5804::authenticate::ManagesieveAuthenticateError;
    use io_managesieve::{
        coroutine::Managesieve, rfc5804::starttls::ManagesieveStartTlsError, session::*,
    };
    #[cfg(feature = "scram")]
    use io_sasl::rfc5802::SaslScramOptions;
    use io_sasl::{
        login::SaslLoginCreds,
        mechanism::{Sasl, SaslMechanism},
        rfc4505::anonymous::SaslAnonymousCreds,
        rfc4616::plain::SaslPlainCreds,
        rfc7628::oauthbearer::SaslOauthbearerCreds,
        xoauth2::SaslXoauth2Creds,
    };
    use secrecy::SecretString;
    #[cfg(feature = "url")]
    use url::Url;

    use crate::scripted::{HANDLE, Step::*, run, script};

    const IO: Io<Managesieve> = Io::new();

    const AUTH_PLAIN: &[u8] = b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n";

    #[test]
    fn tcp_transport_yields_tcp_connect_then_reads_the_greeting() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"IMPLEMENTATION\" \"Example1\"\r\n\"VERSION\" \"1.0\"\r\nOK\r\n"),
        ];
        let (handle, data) = script(open(tcp(), None, Default::default()), &steps).unwrap();

        assert_eq!(handle, HANDLE);
        assert_eq!(data.capabilities.version().unwrap(), "1.0");
    }

    #[test]
    fn unix_transport_yields_unix_connect() {
        let transport = ManagesieveSessionTransport::Unix("/run/sieve.sock".to_string());
        let steps = [
            Connect(NetEndpoint::Unix("/run/sieve.sock".to_string())),
            Read(b"OK\r\n"),
        ];

        script(open(transport, None, Default::default()), &steps).unwrap();
    }

    #[test]
    fn starttls_over_tls_fails_before_opening_a_socket() {
        let transport = ManagesieveSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 4190,
        };
        let err = script(open(transport, None, starttls()), &[]).unwrap_err();

        assert!(matches!(err, ManagesieveSessionOpenError::StartTlsOverTls));
    }

    #[test]
    fn starttls_over_a_local_socket_fails_before_opening_a_socket() {
        let transport = ManagesieveSessionTransport::Unix("/run/sieve.sock".to_string());
        let err = script(open(transport, None, starttls()), &[]).unwrap_err();

        assert!(matches!(err, ManagesieveSessionOpenError::StartTlsOverUnix));
    }

    #[test]
    fn starttls_against_a_server_without_it_refuses_the_session() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"SIEVE\" \"fileinto\"\r\nOK\r\n"),
        ];
        let err = script(open(tcp(), None, starttls()), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveSessionOpenError::StartTlsUnsupported
        ));
    }

    /// The caller swaps in the TLS stream; the server then re-issues its
    /// capabilities rather than the client trusting the cleartext ones.
    #[test]
    fn starttls_reaches_the_upgrade_then_reads_the_new_capabilities() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"STARTTLS\"\r\nOK\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"OK\r\n"),
            TlsUpgrade("localhost", &[]),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        ];
        let (_, data) = script(open(tcp(), None, starttls()), &steps).unwrap();

        assert_eq!(data.capabilities.sasl(), ["PLAIN"]);
        assert!(!data.capabilities.starttls());
    }

    /// The upgrade offers the ALPN protocols of the options, and the
    /// connection opens with their network profile.
    #[test]
    fn the_session_connects_with_its_profile_and_alpn() {
        let opts = ManagesieveSessionOpenOptions {
            starttls: true,
            alpn: vec!["sieve".to_string()],
            profile: NetProfile(3),
            ..Default::default()
        };
        let steps = [
            ConnectWith(tcp_endpoint(), NetProfile(3)),
            Read(b"\"STARTTLS\"\r\nOK\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"OK\r\n"),
            TlsUpgrade("localhost", &["sieve"]),
            Read(b"OK\r\n"),
        ];
        script(open(tcp(), None, opts), &steps).unwrap();

        let transport = ManagesieveSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 4190,
        };
        let opts = ManagesieveSessionOpenOptions {
            alpn: vec!["sieve".to_string()],
            ..Default::default()
        };
        let endpoint = NetEndpoint::Tls {
            host: "localhost".to_string(),
            port: 4190,
            alpn: vec!["sieve".to_string()],
        };
        let steps = [Connect(endpoint), Read(b"OK\r\n")];
        script(open(transport, None, opts), &steps).unwrap();
    }

    /// Bytes injected behind the OK of STARTTLS refuse the upgrade before
    /// the host is asked for it, and stay unread.
    #[test]
    fn bytes_past_the_starttls_ok_refuse_the_upgrade() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"STARTTLS\"\r\nOK\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"OK\r\nAUTHENTICATE \"PLAIN\"\r\n"),
        ];
        let run = run(open(tcp(), None, starttls()), &steps);

        assert!(matches!(
            run.output,
            Err(ManagesieveSessionOpenError::StartTls(
                ManagesieveStartTlsError::Injection
            ))
        ));
        assert_eq!(run.unread, b"AUTHENTICATE \"PLAIN\"\r\n");
    }

    #[test]
    fn plain_over_cleartext_is_refused_and_allowed_on_demand() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        ];
        let err = script(open(tcp(), Some(plain()), Default::default()), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveSessionOpenError::CleartextAuth(SaslMechanism::Plain)
        ));

        let opts = ManagesieveSessionOpenOptions {
            allow_cleartext_auth: true,
            ..Default::default()
        };
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
            Write(AUTH_PLAIN),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            Read(b"OK\r\n"),
        ];
        script(open(tcp(), Some(plain()), opts), &steps).unwrap();
    }

    #[test]
    fn every_mechanism_disclosing_a_credential_is_refused_over_cleartext() {
        let replayable: Vec<Sasl> = vec![
            plain(),
            SaslLoginCreds {
                username: "alice".to_string(),
                password: SecretString::from("secret"),
            }
            .into(),
            SaslOauthbearerCreds {
                username: "alice".to_string(),
                host: "localhost".to_string(),
                port: 4190,
                token: SecretString::from("vF9dft4qmT"),
            }
            .into(),
            SaslXoauth2Creds {
                username: "alice".to_string(),
                token: SecretString::from("vF9dft4qmT"),
            }
            .into(),
        ];

        for sasl in replayable {
            let mechanism = sasl.mechanism();
            let steps = [Connect(tcp_endpoint()), Read(b"OK\r\n")];
            let err = script(open(tcp(), Some(sasl), Default::default()), &steps).unwrap_err();

            assert!(
                matches!(err, ManagesieveSessionOpenError::CleartextAuth(refused) if refused == mechanism),
                "expected CleartextAuth for {mechanism:?}, got {err:?}"
            );
        }

        let anonymous: Sasl = SaslAnonymousCreds { message: None }.into();
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"OK\r\n"),
            Write(b"AUTHENTICATE \"ANONYMOUS\" \"\"\r\n"),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            Read(b"OK\r\n"),
        ];

        script(open(tcp(), Some(anonymous), Default::default()), &steps)
            .expect("ANONYMOUS discloses nothing, so the session authenticates");
    }

    #[test]
    fn a_protected_transport_carries_plain_without_asking() {
        let transport = ManagesieveSessionTransport::Unix("/run/sieve.sock".to_string());
        let steps = [
            Connect(NetEndpoint::Unix("/run/sieve.sock".to_string())),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
            Write(AUTH_PLAIN),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            Read(b"\"OWNER\" \"alice\"\r\nOK\r\n"),
        ];
        let (_, data) = script(open(transport, Some(plain()), Default::default()), &steps).unwrap();

        assert_eq!(data.capabilities.owner().unwrap(), "alice");
    }

    /// A derivation of `u32::MAX` rounds would not return, so the test
    /// ending is the proof none ran.
    #[cfg(feature = "scram")]
    #[test]
    fn a_scram_iteration_count_above_the_ceiling_fails_without_deriving() {
        use alloc::format;

        use base64::{Engine, engine::general_purpose::STANDARD as base64};
        use io_sasl::{
            rfc5801::SaslGs2ChannelBinding,
            rfc5802::{SaslScramCreds, SaslScramError},
        };

        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil"),
            nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let opts = ManagesieveSessionOpenOptions {
            scram: SaslScramOptions {
                max_iterations: Some(10_000),
                ..Default::default()
            },
            ..Default::default()
        };

        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                            s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4294967295";
        let challenge = format!("\"{}\"\r\n", base64.encode(server_first));
        let client_first = format!(
            "AUTHENTICATE \"SCRAM-SHA-256\" \"{}\"\r\n",
            base64.encode("n,,n=user,r=rOprNGfwEbeRWgbNEkqO")
        );

        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"SASL\" \"SCRAM-SHA-256\"\r\nOK\r\n"),
            Write(client_first.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"\"*\"\r\n"),
            Read(b"NO \"aborted\"\r\n"),
        ];
        let err = script(open(tcp(), Some(Sasl::ScramSha256(creds)), opts), &steps).unwrap_err();

        let ManagesieveSessionOpenError::Authenticate(ManagesieveAuthenticateError::Scram(
            SaslScramError::IterationCountTooHigh { count, max },
        )) = err
        else {
            panic!("expected IterationCountTooHigh, got {err:?}");
        };

        assert_eq!(count, u32::MAX);
        assert_eq!(max, 10_000);
    }

    #[cfg(feature = "url")]
    #[test]
    fn urls_map_onto_transports() {
        let url = Url::parse("sieve://example.org").unwrap();
        let expected = ManagesieveSessionTransport::Tcp {
            host: "example.org".to_string(),
            port: 4190,
        };
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );

        let url = Url::parse("sieves://example.org:5190").unwrap();
        let expected = ManagesieveSessionTransport::Tls {
            host: "example.org".to_string(),
            port: 5190,
        };
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );

        let url = Url::parse("unix:///run/sieve.sock").unwrap();
        let expected = ManagesieveSessionTransport::Unix("/run/sieve.sock".to_string());
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );

        let url = Url::parse("http://example.org").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        assert!(matches!(
            err,
            ManagesieveSessionOpenError::UrlUnsupportedScheme(_, _)
        ));

        let url = Url::parse("sieve://").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        assert!(matches!(
            err,
            ManagesieveSessionOpenError::UrlMissingHost(_)
        ));
    }

    #[cfg(feature = "url")]
    #[test]
    fn url_errors_show_scheme_host_and_port_only() {
        let url = Url::parse("https://alice:hunter2@example.org:8443/sieve?token=abc").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        assert_eq!(
            "ManageSieve URL `https://example.org:8443` has unsupported scheme `https` \
             (expected `sieve`, `sieves` or `unix`)",
            err.to_string()
        );

        let url = Url::parse("sieve:alice:hunter2").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        assert_eq!("ManageSieve URL `sieve:` has no host", err.to_string());

        let url = Url::parse("alice:hunter2@example.org").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("alice"), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    #[cfg(feature = "url")]
    #[test]
    fn an_ipv6_url_host_loses_its_brackets() {
        let url = Url::parse("sieves://[2001:db8::25]:5190").unwrap();
        let expected = ManagesieveSessionTransport::Tls {
            host: "2001:db8::25".to_string(),
            port: 5190,
        };
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );

        let url = Url::parse("sieve://192.0.2.25").unwrap();
        let expected = ManagesieveSessionTransport::Tcp {
            host: "192.0.2.25".to_string(),
            port: 4190,
        };
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );
    }

    #[test]
    fn the_default_port_ignores_the_scheme_and_alpn_stays_empty() {
        assert_eq!(default_port("sieve"), 4190);
        assert_eq!(default_port("sieves"), 4190);
        assert!(default_alpn().is_empty());
    }

    fn tcp() -> ManagesieveSessionTransport {
        ManagesieveSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 4190,
        }
    }

    fn tcp_endpoint() -> NetEndpoint {
        NetEndpoint::Tcp {
            host: "localhost".to_string(),
            port: 4190,
        }
    }

    fn starttls() -> ManagesieveSessionOpenOptions {
        ManagesieveSessionOpenOptions {
            starttls: true,
            ..Default::default()
        }
    }

    fn plain() -> Sasl {
        SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: SecretString::from("secret"),
        }
        .into()
    }

    async fn open(
        transport: ManagesieveSessionTransport,
        sasl: Option<Sasl>,
        opts: ManagesieveSessionOpenOptions,
    ) -> Result<(Handle, ManagesieveSessionOpenData), ManagesieveSessionOpenError> {
        managesieve_session_open(IO, &transport, sasl, opts).await
    }
}
