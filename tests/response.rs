//! # Responses
//!
//! The response parser every command rests on, with the cases no command
//! test reaches: a literal resuming a line, a response code holding one, a
//! malformed status or code.

extern crate alloc;

mod response {
    use alloc::{string::ToString, vec};

    use io_managesieve::rfc5804::response::*;

    #[test]
    fn parses_a_capability_response() {
        let buf = b"\"IMPLEMENTATION\" \"Example1\"\r\n\"SIEVE\" \"fileinto vacation\"\r\n\"STARTTLS\"\r\nOK\r\n";
        let (response, consumed) = ManagesieveResponse::parse(buf).unwrap().unwrap();

        assert_eq!(consumed, buf.len());
        assert_eq!(response.data.len(), 3);
        assert_eq!(response.data[0].string(0).unwrap(), b"IMPLEMENTATION");
        assert_eq!(response.data[0].string(1).unwrap(), b"Example1");
        assert_eq!(response.data[2].tokens.len(), 1);
        assert_eq!(response.completion.status, ManagesieveStatus::Ok);
        assert_eq!(response.completion.code, None);
        assert_eq!(response.completion.text, None);
    }

    #[test]
    fn parses_a_listscripts_response_mixing_quoted_and_literal_names() {
        let buf = b"\"summer\"\r\n{13}\r\nclever\"script\r\n\"main\" ACTIVE\r\nOK\r\n";
        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();

        assert_eq!(response.data[1].string(0).unwrap(), b"clever\"script");
        assert!(!response.data[1].has_atom("ACTIVE"));
        assert_eq!(response.data[2].string(0).unwrap(), b"main");
        assert!(response.data[2].has_atom("active"));
    }

    #[test]
    fn parses_a_rejection_and_its_response_code() {
        let buf = b"NO (NONEXISTENT) \"There is no script by that name\"\r\n";
        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();
        let completion = response.into_result().unwrap_err();

        assert_eq!(completion.status, ManagesieveStatus::No);
        assert_eq!(completion.code, Some(ManagesieveResponseCode::Nonexistent));
        assert_eq!(
            completion.to_string(),
            "NO (NONEXISTENT) There is no script by that name"
        );
    }

    #[test]
    fn reads_a_quota_detail_and_falls_back_to_the_level_above() {
        let cases = [
            (
                &b"NO (QUOTA/MAXSIZE) \"too big\"\r\n"[..],
                ManagesieveResponseCode::Quota(Some(ManagesieveQuota::MaxSize)),
            ),
            (
                &b"NO (QUOTA/MAXSCRIPTS) \"too many\"\r\n"[..],
                ManagesieveResponseCode::Quota(Some(ManagesieveQuota::MaxScripts)),
            ),
            (
                &b"NO (QUOTA/SOMETHINGELSE) \"nope\"\r\n"[..],
                ManagesieveResponseCode::Quota(None),
            ),
            (
                &b"NO (LIMIT/CONNECTIONS) \"nope\"\r\n"[..],
                ManagesieveResponseCode::Other(String::from("LIMIT/CONNECTIONS")),
            ),
        ];

        for (buf, expected) in cases {
            let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();
            assert_eq!(response.completion.code, Some(expected));
        }
    }

    #[test]
    fn parses_a_response_code_carrying_a_literal_argument() {
        let buf = b"OK (TAG {16}\r\nSTARTTLS-SYNC-42) \"Done\"\r\n";
        let (response, consumed) = ManagesieveResponse::parse(buf).unwrap().unwrap();

        assert_eq!(consumed, buf.len());
        assert_eq!(
            response.completion.code,
            Some(ManagesieveResponseCode::Tag(String::from(
                "STARTTLS-SYNC-42"
            )))
        );
        assert_eq!(response.completion.text.unwrap(), "Done");
    }

    #[test]
    fn parses_a_multiline_rejection_text_sent_as_a_literal() {
        let buf = b"NO {30}\r\nline 2: Syntax error\r\nline 3: \r\n";
        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();

        assert_eq!(
            response.completion.text.unwrap(),
            "line 2: Syntax error\r\nline 3: "
        );
    }

    #[test]
    fn renders_a_response_for_a_diagnostic_command() {
        let buf = b"\"main\" ACTIVE\r\n{7}\r\nsummer\n\r\nOK (WARNINGS) \"careful\"\r\n";
        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();

        assert_eq!(
            response.to_string(),
            "\"main\" ACTIVE\n\"summer\\n\"\nOK (WARNINGS) careful"
        );
    }

    #[test]
    fn reports_an_incomplete_response() {
        let buf = b"\"IMPLEMENTATION\" \"Example1\"\r\n";
        assert_eq!(ManagesieveResponse::parse(buf).unwrap(), None);
    }

    #[test]
    fn refuses_an_unknown_completion_status() {
        let err = ManagesieveResponse::parse(b"MAYBE\r\n").unwrap_err();
        let ManagesieveResponseParseError::UnknownStatus(status) = err else {
            panic!("expected UnknownStatus, got {err:?}");
        };
        assert_eq!(status, "MAYBE");
    }

    #[test]
    fn refuses_an_unterminated_response_code() {
        let err = ManagesieveResponse::parse(b"NO (NONEXISTENT \"oops\"\r\n").unwrap_err();
        assert!(matches!(
            err,
            ManagesieveResponseParseError::UnterminatedResponseCode
        ));

        let err = ManagesieveResponse::parse(b"NO () \"oops\"\r\n").unwrap_err();
        assert!(matches!(
            err,
            ManagesieveResponseParseError::EmptyResponseCode
        ));
    }

    #[test]
    fn keeps_malformed_utf8_readable_rather_than_failing() {
        let buf = b"NO \"caf\xe9\"\r\n";
        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();

        assert_eq!(response.completion.text.unwrap(), "caf\u{fffd}");
    }

    #[test]
    fn refuses_a_line_opening_on_a_parenthesis() {
        let err = ManagesieveResponse::parse(b"(FOO)\r\n").unwrap_err();
        assert!(matches!(
            err,
            ManagesieveResponseParseError::UnexpectedByte(b'(')
        ));

        let err = ManagesieveResponse::parse(b"\"name\" (FOO)\r\n").unwrap_err();
        assert!(matches!(
            err,
            ManagesieveResponseParseError::UnexpectedByte(b'(')
        ));

        let err = ManagesieveResponse::parse(b"\r\n").unwrap_err();
        assert!(matches!(err, ManagesieveResponseParseError::EmptyLine));
    }

    #[test]
    fn renders_every_response_code_it_models() {
        let codes = vec![
            (ManagesieveResponseCode::AuthTooWeak, "AUTH-TOO-WEAK"),
            (ManagesieveResponseCode::EncryptNeeded, "ENCRYPT-NEEDED"),
            (ManagesieveResponseCode::Quota(None), "QUOTA"),
            (
                ManagesieveResponseCode::Referral(String::from("sieve://a")),
                "REFERRAL sieve://a",
            ),
            (ManagesieveResponseCode::Sasl(vec![]), "SASL"),
            (
                ManagesieveResponseCode::TransitionNeeded,
                "TRANSITION-NEEDED",
            ),
            (ManagesieveResponseCode::TryLater, "TRYLATER"),
            (ManagesieveResponseCode::Active, "ACTIVE"),
            (ManagesieveResponseCode::Nonexistent, "NONEXISTENT"),
            (ManagesieveResponseCode::AlreadyExists, "ALREADYEXISTS"),
            (ManagesieveResponseCode::Warnings, "WARNINGS"),
            (
                ManagesieveResponseCode::Quota(Some(ManagesieveQuota::MaxScripts)),
                "QUOTA/MAXSCRIPTS",
            ),
            (
                ManagesieveResponseCode::Quota(Some(ManagesieveQuota::MaxSize)),
                "QUOTA/MAXSIZE",
            ),
            (
                ManagesieveResponseCode::Tag(String::from("sync-1")),
                "TAG sync-1",
            ),
            (
                ManagesieveResponseCode::Other(String::from("LIMIT/CONNECTIONS")),
                "LIMIT/CONNECTIONS",
            ),
        ];

        for (code, rendered) in codes {
            assert_eq!(code.to_string(), rendered);
        }

        assert_eq!(ManagesieveStatus::Bye.to_string(), "BYE");
    }
}
