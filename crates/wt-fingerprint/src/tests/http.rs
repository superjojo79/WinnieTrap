//! Rendu HTTP/1.x octet-exact : goldens, ordre et casse des en-tetes, mode
//! HEAD, versions et politiques de connexion, phrases de raison et refus types.

use std::collections::BTreeSet;

use super::*;
use crate::{
    ConnectionPolicy, HttpVersion, RenderError, RenderOptions, reason_phrase, render_response,
};
use wt_core::ResponsePlan;

fn render(
    plan: &ResponsePlan,
    version: HttpVersion,
    connection: ConnectionPolicy,
    head_only: bool,
) -> Vec<u8> {
    render_response(plan, &options(version, connection, head_only)).expect("rendu HTTP")
}

fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

#[test]
fn golden_static_200_response_byte_exact() {
    let plan = plan(
        200,
        vec![
            header("Server", "Apache/2.4.49 (Unix)"),
            header("Content-Type", "text/html; charset=iso-8859-1"),
            header("X-Custom", "Value"),
        ],
        b"<html>OK</html>",
        1234,
    );
    let bytes = render_response(
        &plan,
        &options(HttpVersion::Http11, ConnectionPolicy::Close, false),
    )
    .expect("rendu 200");
    let expected = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Date: Thu, 31 Dec 2026 00:00:00 GMT\r\n",
        "Server: Apache/2.4.49 (Unix)\r\n",
        "Content-Type: text/html; charset=iso-8859-1\r\n",
        "X-Custom: Value\r\n",
        "Content-Length: 15\r\n",
        "Connection: close\r\n",
        "\r\n",
        "<html>OK</html>"
    );
    assert_eq!(bytes, expected.as_bytes());
    assert_eq!(bytes.len(), expected.len());

    let mut other_delay = plan.clone();
    other_delay.delay_ms = 0;
    assert_eq!(
        render_response(
            &other_delay,
            &options(HttpVersion::Http11, ConnectionPolicy::Close, false)
        )
        .expect("rendu sans delai"),
        bytes
    );
    let mut max_delay = plan;
    max_delay.delay_ms = u64::MAX;
    assert_eq!(
        render_response(
            &max_delay,
            &options(HttpVersion::Http11, ConnectionPolicy::Close, false)
        )
        .expect("rendu delai max"),
        bytes
    );

    assert_eq!(count_occurrences(&bytes, b"Server:"), 1);
    assert_eq!(count_occurrences(&bytes, b"Content-Length:"), 1);
    assert_eq!(count_occurrences(&bytes, b"Connection:"), 1);
    assert_eq!(count_occurrences(&bytes, b"Transfer-Encoding"), 0);
    assert_eq!(count_occurrences(&bytes, b"X-Powered-By:"), 0);
    assert_eq!(count_occurrences(&bytes, b"chunked"), 0);
}

#[test]
fn golden_404_error_page_from_wt_core_with_substitution() {
    let rule = apache_rule();
    let evaluation = evaluate_request(
        &rule,
        "GET",
        "/absente",
        "HTTP/1.1",
        "web-intranet-01",
        8080,
    );
    assert_eq!(evaluation.response.status, 404);
    assert_eq!(evaluation.response.delay_ms, 0);
    assert_eq!(
        evaluation.response.headers,
        vec![
            header("Server", "Apache/2.4.49 (Unix)"),
            header("Content-Type", "text/html; charset=iso-8859-1"),
        ]
    );
    let template = &rule
        .fingerprint
        .error_pages
        .get("404")
        .expect("page 404")
        .body_template;
    assert!(template.contains("{{env.hostname}}"));
    assert!(template.contains("{{env.port}}"));
    let expected_body = template
        .replace("{{env.hostname}}", "web-intranet-01")
        .replace("{{env.port}}", "8080");
    assert_eq!(evaluation.response.body, expected_body.as_bytes());
    assert!(
        expected_body.contains(
            "<address>Apache/2.4.49 (Unix) Server at web-intranet-01 Port 8080</address>"
        )
    );
    assert!(!expected_body.contains("{{"));
    assert!(expected_body.ends_with("</body></html>\n"));

    let bytes = render_response(
        &evaluation.response,
        &options(HttpVersion::Http11, ConnectionPolicy::Close, false),
    )
    .expect("rendu 404");
    let expected = format!(
        "HTTP/1.1 404 Not Found\r\nDate: {}\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        fixed_date(),
        expected_body.len(),
        expected_body
    );
    assert_eq!(bytes, expected.as_bytes());
    assert_eq!(
        count_occurrences(&bytes, b"Server: Apache/2.4.49 (Unix)"),
        1
    );
    assert_eq!(count_occurrences(&bytes, b"Content-Type:"), 1);
    assert_eq!(count_occurrences(&bytes, b"Content-Length:"), 1);
    assert_eq!(count_occurrences(&bytes, b"Connection:"), 1);
    assert_eq!(count_occurrences(&bytes, b"{{env.hostname}}"), 0);

    let weird_env = wt_core::RenderEnv::new("hote&01", 4444);
    let weird_body = weird_env.render_error_template(template).into_bytes();
    let weird_text = std::str::from_utf8(&weird_body).expect("corps UTF-8");
    assert!(weird_text.contains("Server at hote&amp;01 Port 4444</address>"));
    assert!(!weird_text.contains("{{"));
    let weird_plan = ResponsePlan {
        status: 404,
        headers: vec![
            header("Server", "Apache/2.4.49 (Unix)"),
            header("Content-Type", "text/html; charset=iso-8859-1"),
        ],
        body: weird_body,
        delay_ms: 0,
    };
    let weird_bytes = render(
        &weird_plan,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        false,
    );
    assert!(
        weird_bytes
            .windows(b"hote&amp;01".len())
            .any(|w| w == b"hote&amp;01")
    );
    assert!(
        weird_bytes
            .windows(b"Port 4444".len())
            .any(|w| w == b"Port 4444")
    );
}

#[test]
fn version_and_connection_matrix() {
    let plan = plan(200, vec![header("X-Test", "v")], b"abc", 0);
    let cases = [
        (
            HttpVersion::Http10,
            "HTTP/1.0",
            ConnectionPolicy::Close,
            "close",
        ),
        (
            HttpVersion::Http10,
            "HTTP/1.0",
            ConnectionPolicy::KeepAlive,
            "keep-alive",
        ),
        (
            HttpVersion::Http11,
            "HTTP/1.1",
            ConnectionPolicy::Close,
            "close",
        ),
        (
            HttpVersion::Http11,
            "HTTP/1.1",
            ConnectionPolicy::KeepAlive,
            "keep-alive",
        ),
    ];
    for (version, version_text, policy, policy_text) in cases {
        assert_eq!(version.as_str(), version_text);
        assert_eq!(policy.header_value(), policy_text);
        let bytes = render(&plan, version, policy, false);
        let expected = format!(
            "{version_text} 200 OK\r\nDate: {}\r\nX-Test: v\r\nContent-Length: 3\r\nConnection: {policy_text}\r\n\r\nabc",
            fixed_date()
        );
        assert_eq!(bytes, expected.as_bytes(), "{version_text} / {policy_text}");
    }

    let http10 = render(&plan, HttpVersion::Http10, ConnectionPolicy::Close, false);
    assert_eq!(
        http10,
        format!(
            "HTTP/1.0 200 OK\r\nDate: {}\r\nX-Test: v\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
            fixed_date()
        )
        .as_bytes()
    );
    let keep_alive = render(
        &plan,
        HttpVersion::Http11,
        ConnectionPolicy::KeepAlive,
        false,
    );
    assert_eq!(
        keep_alive,
        format!(
            "HTTP/1.1 200 OK\r\nDate: {}\r\nX-Test: v\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nabc",
            fixed_date()
        )
        .as_bytes()
    );
}

#[test]
fn header_order_case_duplicates_and_empty_values_preserved() {
    let plan = plan(
        200,
        vec![
            header("X-First", "one"),
            header("x-first", "two"),
            header("X-Mixed-Case", "VaL"),
            header("Set-Cookie", "a=1"),
            header("Set-Cookie", "b=2"),
            header("X-Empty", ""),
            header("X-Colon", "a: b"),
            header("X-Tab", "a\tb"),
            header("X-Utf8", "café"),
            header("Server", "Srv/1.0"),
            header("server", "Srv/2.0"),
        ],
        b"",
        0,
    );
    let bytes = render(&plan, HttpVersion::Http11, ConnectionPolicy::Close, false);
    let expected = format!(
        concat!(
            "HTTP/1.1 200 OK\r\n",
            "Date: {}\r\n",
            "X-First: one\r\n",
            "x-first: two\r\n",
            "X-Mixed-Case: VaL\r\n",
            "Set-Cookie: a=1\r\n",
            "Set-Cookie: b=2\r\n",
            "X-Empty: \r\n",
            "X-Colon: a: b\r\n",
            "X-Tab: a\tb\r\n",
            "X-Utf8: café\r\n",
            "Server: Srv/1.0\r\n",
            "server: Srv/2.0\r\n",
            "Content-Length: 0\r\n",
            "Connection: close\r\n",
            "\r\n"
        ),
        fixed_date()
    );
    assert_eq!(bytes, expected.as_bytes());
    assert_eq!(count_occurrences(&bytes, b"Set-Cookie:"), 2);
    assert_eq!(count_occurrences(&bytes, b"Server:"), 1);
    assert_eq!(count_occurrences(&bytes, b"server:"), 1);
    assert_eq!(bytes.iter().filter(|byte| **byte == b'\r').count(), 16);
    assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 16);
}

#[test]
fn head_mode_binary_multibyte_and_empty_bodies() {
    let binary = vec![0x00, 0x0d, 0x0a, 0xff, 0x80, 0x00];
    let plan_binary = plan(
        200,
        vec![header("Content-Type", "application/octet-stream")],
        &binary,
        0,
    );
    let get_bytes = render(
        &plan_binary,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        false,
    );
    let head_bytes = render(
        &plan_binary,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        true,
    );
    let body_start = get_bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("separateur")
        + 4;
    assert_eq!(&get_bytes[body_start..], binary.as_slice());
    assert_eq!(
        &get_bytes[..body_start],
        format!(
            "HTTP/1.1 200 OK\r\nDate: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: 6\r\nConnection: close\r\n\r\n",
            fixed_date()
        )
        .as_bytes()
    );
    assert_eq!(
        head_bytes,
        get_bytes[..body_start].to_vec(),
        "HEAD omet le corps binaire"
    );

    let multibyte = "é€".as_bytes();
    assert_eq!(multibyte.len(), 5);
    let plan_text = plan(
        200,
        vec![header("Content-Type", "text/plain; charset=utf-8")],
        multibyte,
        0,
    );
    let get_text = render(
        &plan_text,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        false,
    );
    let head_text = render(
        &plan_text,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        true,
    );
    let text_body_start = get_text
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("separateur")
        + 4;
    assert_eq!(&get_text[text_body_start..], multibyte);
    assert!(
        std::str::from_utf8(&get_text[..text_body_start])
            .expect("en-tetes")
            .contains("\r\nContent-Length: 5\r\n")
    );
    assert_eq!(head_text, get_text[..text_body_start].to_vec());
    assert!(
        std::str::from_utf8(&head_text)
            .expect("en-tetes")
            .contains("\r\nContent-Length: 5\r\n")
    );

    let plan_empty = plan(200, vec![header("X-Empty-Body", "yes")], b"", 0);
    let empty_get = render(
        &plan_empty,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        false,
    );
    let empty_head = render(
        &plan_empty,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        true,
    );
    let expected_empty = format!(
        "HTTP/1.1 200 OK\r\nDate: {}\r\nX-Empty-Body: yes\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        fixed_date()
    );
    assert_eq!(empty_get, expected_empty.as_bytes());
    assert_eq!(empty_head, empty_get);
    assert!(empty_get.ends_with(b"\r\n\r\n"));

    let plan_ten = plan(200, vec![], b"0123456789", 0);
    let ten_get = render(
        &plan_ten,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        false,
    );
    let ten_head = render(
        &plan_ten,
        HttpVersion::Http11,
        ConnectionPolicy::Close,
        true,
    );
    assert!(
        std::str::from_utf8(&ten_get[..])
            .expect("en-tetes et corps ASCII")
            .contains("\r\nContent-Length: 10\r\n")
    );
    assert_eq!(ten_get.len(), ten_head.len() + 10);
    assert_eq!(&ten_get[ten_head.len()..], b"0123456789");

    let plan_204 = plan(204, vec![], b"", 0);
    assert_eq!(
        render(
            &plan_204,
            HttpVersion::Http11,
            ConnectionPolicy::Close,
            false
        ),
        format!(
            "HTTP/1.1 204 No Content\r\nDate: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            fixed_date()
        )
        .as_bytes()
    );
}

#[test]
fn no_headers_adds_only_managed_headers_and_no_framework_header() {
    let plan = plan(200, vec![], b"ok", 0);
    let bytes = render(
        &plan,
        HttpVersion::Http11,
        ConnectionPolicy::KeepAlive,
        false,
    );
    let expected = format!(
        "HTTP/1.1 200 OK\r\nDate: {}\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
        fixed_date()
    );
    assert_eq!(bytes, expected.as_bytes());
    assert_eq!(count_occurrences(&bytes, b"Server:"), 0);
    assert_eq!(count_occurrences(&bytes, b"Transfer-Encoding:"), 0);
    assert_eq!(count_occurrences(&bytes, b"Content-Length:"), 1);
    assert_eq!(count_occurrences(&bytes, b"Connection:"), 1);
    assert_eq!(count_occurrences(&bytes, b"Date:"), 1);
}

#[test]
fn body_placeholders_are_not_substituted_by_renderer() {
    let body = b"{{env.hostname}} {{env.port}}";
    let plan = plan(200, vec![header("X-Test", "1")], body, 0);
    let bytes = render(&plan, HttpVersion::Http11, ConnectionPolicy::Close, false);
    let body_start = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("separateur")
        + 4;
    assert_eq!(&bytes[body_start..], body);
    assert!(
        std::str::from_utf8(&bytes[body_start..])
            .expect("corps")
            .contains("{{env.hostname}}")
    );
}

#[test]
fn reason_phrase_table_is_exhaustive_and_unknown_statuses_fail() {
    let table: [(u16, &str); 62] = [
        (100, "Continue"),
        (101, "Switching Protocols"),
        (102, "Processing"),
        (103, "Early Hints"),
        (200, "OK"),
        (201, "Created"),
        (202, "Accepted"),
        (203, "Non-Authoritative Information"),
        (204, "No Content"),
        (205, "Reset Content"),
        (206, "Partial Content"),
        (207, "Multi-Status"),
        (208, "Already Reported"),
        (226, "IM Used"),
        (300, "Multiple Choices"),
        (301, "Moved Permanently"),
        (302, "Found"),
        (303, "See Other"),
        (304, "Not Modified"),
        (305, "Use Proxy"),
        (307, "Temporary Redirect"),
        (308, "Permanent Redirect"),
        (400, "Bad Request"),
        (401, "Unauthorized"),
        (402, "Payment Required"),
        (403, "Forbidden"),
        (404, "Not Found"),
        (405, "Method Not Allowed"),
        (406, "Not Acceptable"),
        (407, "Proxy Authentication Required"),
        (408, "Request Timeout"),
        (409, "Conflict"),
        (410, "Gone"),
        (411, "Length Required"),
        (412, "Precondition Failed"),
        (413, "Content Too Large"),
        (414, "URI Too Long"),
        (415, "Unsupported Media Type"),
        (416, "Range Not Satisfiable"),
        (417, "Expectation Failed"),
        (418, "I'm a teapot"),
        (421, "Misdirected Request"),
        (422, "Unprocessable Content"),
        (423, "Locked"),
        (424, "Failed Dependency"),
        (425, "Too Early"),
        (426, "Upgrade Required"),
        (428, "Precondition Required"),
        (429, "Too Many Requests"),
        (431, "Request Header Fields Too Large"),
        (451, "Unavailable For Legal Reasons"),
        (500, "Internal Server Error"),
        (501, "Not Implemented"),
        (502, "Bad Gateway"),
        (503, "Service Unavailable"),
        (504, "Gateway Timeout"),
        (505, "HTTP Version Not Supported"),
        (506, "Variant Also Negotiates"),
        (507, "Insufficient Storage"),
        (508, "Loop Detected"),
        (510, "Not Extended"),
        (511, "Network Authentication Required"),
    ];
    let mut seen = BTreeSet::new();
    for (status, phrase) in table {
        assert!(
            seen.insert(status),
            "statut duplique dans la table : {status}"
        );
        assert_eq!(reason_phrase(status), Some(phrase), "statut {status}");
        let plan = plan(status, vec![], b"", 0);
        let bytes = render(&plan, HttpVersion::Http11, ConnectionPolicy::Close, false);
        let expected = format!(
            "HTTP/1.1 {status} {phrase}\r\nDate: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            fixed_date()
        );
        assert_eq!(bytes, expected.as_bytes(), "statut {status}");
    }

    let rule = apache_rule();
    for status_text in rule.fingerprint.error_pages.keys() {
        let status: u16 = status_text.parse().expect("statut de page d'erreur");
        assert!(reason_phrase(status).is_some(), "statut {status}");
    }

    for status in [
        0_u16, 1, 99, 104, 110, 199, 209, 218, 299, 306, 309, 399, 419, 420, 427, 430, 450, 452,
        509, 513, 599, 600, 999, 1000, 65535,
    ] {
        assert_eq!(reason_phrase(status), None, "statut inconnu {status}");
        let plan = plan(status, vec![], b"corps", 0);
        assert_eq!(
            render_response(
                &plan,
                &options(HttpVersion::Http11, ConnectionPolicy::Close, false)
            ),
            Err(RenderError::UnknownStatus(status)),
            "statut inconnu {status}"
        );
    }

    let unknown_plan = plan(199, vec![header("Connection", "close")], b"", 0);
    let invalid_date = RenderOptions {
        date_imf_fixdate: "",
        version: HttpVersion::Http11,
        connection: ConnectionPolicy::Close,
        head_only: false,
    };
    assert_eq!(
        render_response(&unknown_plan, &invalid_date),
        Err(RenderError::UnknownStatus(199))
    );
}

#[test]
fn reserved_header_collisions_fail_closed() {
    let reserved = [
        "Date",
        "date",
        "DATE",
        "dAtE",
        "Content-Length",
        "content-length",
        "CONTENT-LENGTH",
        "cOnTeNt-LeNgTh",
        "Connection",
        "connection",
        "CONNECTION",
        "Transfer-Encoding",
        "transfer-encoding",
        "TRANSFER-ENCODING",
        "tRaNsFeR-eNcOdInG",
    ];
    for name in reserved {
        let plan = plan(
            200,
            vec![header("X-Ok", "1"), header(name, "valeur")],
            b"ok",
            0,
        );
        let error = render_response(
            &plan,
            &options(HttpVersion::Http11, ConnectionPolicy::Close, false),
        )
        .expect_err("en-tete reserve");
        assert_eq!(
            error,
            RenderError::ReservedHeader {
                name: name.to_owned(),
            },
            "{name}"
        );
        assert_eq!(error.to_string(), format!("{error:?}"));
        let dynamic: &dyn std::error::Error = &error;
        assert!(dynamic.source().is_none());
    }

    for name in [
        "X-Date",
        "Datex",
        "X-Content-Length",
        "Content-Length-X",
        "X-Connection",
        "Connection-Info",
        "X-Transfer-Encoding",
        "Server",
        "Trailer",
    ] {
        let plan = plan(200, vec![header(name, "v")], b"", 0);
        let bytes = render(&plan, HttpVersion::Http11, ConnectionPolicy::Close, false);
        let expected_line = format!("{name}: v\r\n");
        assert!(
            bytes
                .windows(expected_line.len())
                .any(|window| window == expected_line.as_bytes()),
            "{name}"
        );
    }

    let order_plan = plan(
        200,
        vec![header("X-Bad", "a\nb"), header("Connection", "close")],
        b"",
        0,
    );
    assert_eq!(
        render_response(
            &order_plan,
            &options(HttpVersion::Http11, ConnectionPolicy::Close, false)
        ),
        Err(RenderError::InvalidHeaderValue {
            name: "X-Bad".to_owned(),
        })
    );
    let reserved_first = plan(
        200,
        vec![header("Connection", "close"), header("X-Bad", "a\nb")],
        b"",
        0,
    );
    assert_eq!(
        render_response(
            &reserved_first,
            &options(HttpVersion::Http11, ConnectionPolicy::Close, false)
        ),
        Err(RenderError::ReservedHeader {
            name: "Connection".to_owned(),
        })
    );
}

#[test]
fn forbidden_bytes_in_header_names_and_values_are_rejected() {
    for name in [
        "X-Bad\rName",
        "X-Bad\nName",
        "X-Bad\0Name",
        "\r",
        "\n",
        "\0",
        "X-\r\n",
        "Date\r",
        "Connection\n",
    ] {
        let plan = plan(200, vec![header(name, "v")], b"", 0);
        assert_eq!(
            render_response(
                &plan,
                &options(HttpVersion::Http11, ConnectionPolicy::Close, false)
            ),
            Err(RenderError::InvalidHeaderName {
                name: name.to_owned(),
            }),
            "nom {name:?}"
        );
    }

    for value in [
        "a\rb", "a\nb", "a\r\nb", "a\0b", "\r", "\n", "\0", "ok\0z", "fin\r",
    ] {
        let plan = plan(200, vec![header("X-Test", value)], b"", 0);
        assert_eq!(
            render_response(
                &plan,
                &options(HttpVersion::Http11, ConnectionPolicy::Close, false)
            ),
            Err(RenderError::InvalidHeaderValue {
                name: "X-Test".to_owned(),
            }),
            "valeur {value:?}"
        );
    }

    for value in ["a b", "a\tb", "a:b", "café", ""] {
        let plan = plan(200, vec![header("X-Test", value)], b"", 0);
        let bytes = render(&plan, HttpVersion::Http11, ConnectionPolicy::Close, false);
        let expected_line = format!("X-Test: {value}\r\n");
        assert!(
            bytes
                .windows(expected_line.len())
                .any(|window| window == expected_line.as_bytes()),
            "valeur valide {value:?}"
        );
    }
}

#[test]
fn invalid_injected_date_is_rejected_before_headers() {
    let invalid_plan = plan(
        200,
        vec![header("Connection", "close"), header("X-Ok", "1")],
        b"",
        0,
    );
    for date in [
        "",
        "\r",
        "\n",
        "\0",
        "ok\r",
        "Thu\r\nInjected: 1",
        "ok\n",
        "a\0b",
    ] {
        let options = RenderOptions {
            date_imf_fixdate: date,
            version: HttpVersion::Http11,
            connection: ConnectionPolicy::Close,
            head_only: false,
        };
        let error = render_response(&invalid_plan, &options).expect_err("date invalide");
        assert_eq!(error, RenderError::InvalidDate, "date {date:?}");
        assert_eq!(error.to_string(), format!("{error:?}"));
        let dynamic: &dyn std::error::Error = &error;
        assert!(dynamic.source().is_none());
    }

    let ok_plan = plan(200, vec![], b"", 0);
    let spaced = RenderOptions {
        date_imf_fixdate: " ",
        version: HttpVersion::Http11,
        connection: ConnectionPolicy::Close,
        head_only: false,
    };
    assert_eq!(
        render_response(&ok_plan, &spaced),
        Ok(
            b"HTTP/1.1 200 OK\r\nDate:  \r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec()
        )
    );
}
