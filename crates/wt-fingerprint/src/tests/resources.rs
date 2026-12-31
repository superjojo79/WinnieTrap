//! Ressources par defaut : decodage des corps statiques, recherche exacte par
//! chemin et methode GET/HEAD, et rendu octet-exact des cas FP-003/FP-004/FP-006.

use super::*;
use crate::{
    ConnectionPolicy, HttpVersion, ResourceError, decode_static_body, default_resource_plan,
    render_response,
};
use wt_core::{DefaultResource, Header, RulePackage, StaticBody, sha256_hex};

const FAVICON_SHA256: &str = "11cbf830db3e729fd94ef14e3d284ed540cd44d9697a013d87baed0976d0b205";
const ROBOTS_BODY: &[u8] = b"User-agent: *\nDisallow: /cgi-bin/\n";

fn resource(path: &str, content_type: &str, body: StaticBody) -> DefaultResource {
    DefaultResource {
        path: path.to_owned(),
        content_type: content_type.to_owned(),
        body,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("sous-sequence presente")
}

#[test]
fn decode_static_body_inline_base64_empty_and_boundaries() {
    assert_eq!(
        decode_static_body(&StaticBody::Inline("café".to_owned())).expect("inline"),
        "café".as_bytes()
    );
    assert_eq!(
        decode_static_body(&StaticBody::Inline(String::new())).expect("inline vide"),
        Vec::<u8>::new()
    );
    assert_eq!(
        decode_static_body(&StaticBody::Base64(String::new())).expect("base64 vide"),
        Vec::<u8>::new()
    );
    assert_eq!(
        decode_static_body(&StaticBody::Base64("aGVsbG8=".to_owned())).expect("base64"),
        b"hello"
    );
    assert_eq!(
        decode_static_body(&StaticBody::Base64("AAEC/w==".to_owned())).expect("base64 binaire"),
        vec![0x00, 0x01, 0x02, 0xff]
    );
    assert_eq!(
        decode_static_body(&StaticBody::Empty).expect("vide"),
        Vec::<u8>::new()
    );

    let rule = apache_rule();
    let resources = rule
        .fingerprint
        .default_resources
        .as_ref()
        .expect("ressources Apache");
    assert_eq!(
        resources[0].body,
        StaticBody::Inline("User-agent: *\nDisallow: /cgi-bin/\n".to_owned())
    );
    let favicon = decode_static_body(&resources[1].body).expect("favicon base64");
    assert_eq!(favicon.len(), 198);
    assert_eq!(sha256_hex(&favicon), FAVICON_SHA256);

    for encoded in [
        "!!!",
        "aGVsbG8",
        "aGVs bG8=",
        "aGVsbG8=\n",
        "-_-_",
        "====",
        "A",
        "aGVsbG8=extra",
        "AA==AA==",
    ] {
        let error = decode_static_body(&StaticBody::Base64(encoded.to_owned()))
            .expect_err("base64 invalide");
        let ResourceError::InvalidBase64 { detail } = &error;
        assert!(!detail.is_empty());
        assert_eq!(error.to_string(), format!("{error:?}"));
        let dynamic: &dyn std::error::Error = &error;
        assert!(dynamic.source().is_none());
    }
}

#[test]
fn apache_default_resources_plans_are_exact() {
    let rule = apache_rule();
    let robots = default_resource_plan(&rule, b"GET", b"/robots.txt")
        .expect("recherche")
        .expect("robots.txt present");
    assert_eq!(robots.status, 200);
    assert_eq!(robots.delay_ms, 0);
    assert_eq!(
        robots.headers,
        vec![
            Header {
                name: "Server".to_owned(),
                value: "Apache/2.4.49 (Unix)".to_owned(),
            },
            Header {
                name: "Content-Type".to_owned(),
                value: "text/plain".to_owned(),
            },
        ]
    );
    assert_eq!(robots.body, ROBOTS_BODY);
    assert_eq!(robots.body.len(), 34);

    for target in [
        &b"/robots.txt?x=1"[..],
        &b"/robots.txt?"[..],
        &b"/robots.txt?a=/favicon.ico"[..],
        &b"/robots.txt?x=1?y=2"[..],
        &b"/robots.txt?q=\xff"[..],
    ] {
        assert_eq!(
            default_resource_plan(&rule, b"GET", target).expect("recherche"),
            Some(robots.clone()),
            "cible avec query : {target:?}"
        );
    }

    for target in [
        &b"/robots.txt/"[..],
        &b"/robots.txt#x"[..],
        &b"/ROBOTS.TXT"[..],
        &b"robots.txt"[..],
        &b"/robots.txt%20"[..],
        &b"//robots.txt"[..],
        &b"/./robots.txt"[..],
        &b"/robots.txt/x"[..],
        &b"/robots.txt\xff"[..],
        &b""[..],
        &b"/"[..],
        &b"/index.html"[..],
    ] {
        assert_eq!(
            default_resource_plan(&rule, b"GET", target).expect("recherche"),
            None,
            "cible hors chemin exact : {target:?}"
        );
    }

    let favicon = default_resource_plan(&rule, b"GET", b"/favicon.ico")
        .expect("recherche")
        .expect("favicon present");
    assert_eq!(favicon.status, 200);
    assert_eq!(favicon.delay_ms, 0);
    assert_eq!(
        favicon.headers,
        vec![
            Header {
                name: "Server".to_owned(),
                value: "Apache/2.4.49 (Unix)".to_owned(),
            },
            Header {
                name: "Content-Type".to_owned(),
                value: "image/x-icon".to_owned(),
            },
        ]
    );
    assert_eq!(favicon.body.len(), 198);
    assert_eq!(sha256_hex(&favicon.body), FAVICON_SHA256);

    let robots_head = default_resource_plan(&rule, b"HEAD", b"/robots.txt")
        .expect("recherche")
        .expect("HEAD robots");
    assert_eq!(robots_head, robots);
    let favicon_head = default_resource_plan(&rule, b"HEAD", b"/favicon.ico?cache=1")
        .expect("recherche")
        .expect("HEAD favicon");
    assert_eq!(favicon_head, favicon);

    for method in [
        &b"POST"[..],
        &b"PUT"[..],
        &b"DELETE"[..],
        &b"OPTIONS"[..],
        &b"PATCH"[..],
        &b"TRACE"[..],
        &b"CONNECT"[..],
        &b"get"[..],
        &b"Get"[..],
        &b"head"[..],
        &b"GET "[..],
        &b" HEAD"[..],
        &b""[..],
    ] {
        for target in [&b"/robots.txt"[..], &b"/favicon.ico"[..], &b"/unknown"[..]] {
            assert_eq!(
                default_resource_plan(&rule, method, target).expect("recherche"),
                None,
                "methode refusee : {method:?} sur {target:?}"
            );
        }
    }
}

#[test]
fn absent_resources_and_custom_resources() {
    let minimal_rule = parse_rule(RULE_9001_JSON);
    assert_eq!(
        default_resource_plan(&minimal_rule, b"GET", b"/robots.txt").expect("recherche"),
        None
    );
    assert_eq!(
        default_resource_plan(&minimal_rule, b"HEAD", b"/robots.txt").expect("recherche"),
        None
    );

    let mut empty_rule: RulePackage = apache_rule();
    empty_rule.fingerprint.default_resources = Some(Vec::new());
    assert_eq!(
        default_resource_plan(&empty_rule, b"GET", b"/robots.txt").expect("recherche"),
        None
    );
    assert_eq!(
        default_resource_plan(&empty_rule, b"HEAD", b"/robots.txt").expect("recherche"),
        None
    );

    let mut custom = apache_rule();
    custom.fingerprint.default_headers = vec![
        Header {
            name: "X-Order".to_owned(),
            value: "1".to_owned(),
        },
        Header {
            name: "Server".to_owned(),
            value: "Custom/1.0".to_owned(),
        },
    ];
    custom.fingerprint.default_resources = Some(vec![
        resource("/dup", "text/plain", StaticBody::Inline("first".to_owned())),
        resource("/dup", "text/html", StaticBody::Inline("second".to_owned())),
        resource("/empty", "application/octet-stream", StaticBody::Empty),
        resource(
            "/inline-empty",
            "text/plain",
            StaticBody::Inline(String::new()),
        ),
        resource(
            "/b64-empty",
            "text/plain",
            StaticBody::Base64(String::new()),
        ),
    ]);

    let duplicate = default_resource_plan(&custom, b"GET", b"/dup?x=1")
        .expect("recherche")
        .expect("premiere ressource");
    assert_eq!(duplicate.status, 200);
    assert_eq!(
        duplicate.headers,
        vec![
            Header {
                name: "X-Order".to_owned(),
                value: "1".to_owned(),
            },
            Header {
                name: "Server".to_owned(),
                value: "Custom/1.0".to_owned(),
            },
            Header {
                name: "Content-Type".to_owned(),
                value: "text/plain".to_owned(),
            },
        ]
    );
    assert_eq!(duplicate.body, b"first");
    assert_eq!(duplicate.delay_ms, 0);

    for path in [&b"/empty"[..], &b"/inline-empty"[..], &b"/b64-empty"[..]] {
        let empty = default_resource_plan(&custom, b"GET", path)
            .expect("recherche")
            .expect("ressource vide");
        assert_eq!(empty.status, 200);
        assert!(empty.body.is_empty());
        assert_eq!(empty.headers.len(), 3);
        assert_eq!(empty.headers[2].name, "Content-Type");
        assert_eq!(empty.delay_ms, 0);
        let rendered = render_response(
            &empty,
            &options(HttpVersion::Http11, ConnectionPolicy::Close, false),
        )
        .expect("rendu corps vide");
        assert_eq!(
            rendered,
            format!(
                "HTTP/1.1 200 OK\r\nDate: {}\r\nX-Order: 1\r\nServer: Custom/1.0\r\nContent-Type: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                fixed_date(),
                if path == b"/empty" {
                    "application/octet-stream"
                } else {
                    "text/plain"
                }
            )
            .into_bytes()
        );
    }

    let mut bad_first = apache_rule();
    bad_first.fingerprint.default_resources = Some(vec![
        resource("/dup", "text/plain", StaticBody::Base64("%%%".to_owned())),
        resource("/dup", "text/plain", StaticBody::Inline("ok".to_owned())),
        resource("/other", "text/plain", StaticBody::Inline("ok".to_owned())),
    ]);
    let error = default_resource_plan(&bad_first, b"GET", b"/dup")
        .expect_err("premiere ressource invalide");
    let ResourceError::InvalidBase64 { detail } = error;
    assert!(!detail.is_empty());
    assert_eq!(
        default_resource_plan(&bad_first, b"GET", b"/unknown").expect("chemin inconnu"),
        None
    );
    assert_eq!(
        default_resource_plan(&bad_first, b"POST", b"/dup").expect("methode refusee"),
        None
    );
    let error = default_resource_plan(&bad_first, b"HEAD", b"/dup?q=1")
        .expect_err("HEAD declenche le decodage");
    assert!(matches!(error, ResourceError::InvalidBase64 { .. }));

    let good_first = custom.clone();
    let plan = default_resource_plan(&good_first, b"GET", b"/dup")
        .expect("recherche")
        .expect("premiere valide");
    assert_eq!(plan.body, b"first");
    assert_eq!(custom.fingerprint.default_headers.len(), 2);
}

#[test]
fn fp003_robots_txt_served_after_unmatched_event() {
    let rule = apache_rule();
    let evaluation = evaluate_request(
        &rule,
        "GET",
        "/robots.txt",
        "HTTP/1.1",
        "web-intranet-01",
        80,
    );
    assert_eq!(unmatched_event_count(&evaluation), 1);
    assert_eq!(evaluation.response.status, 404);

    let plan = default_resource_plan(&rule, b"GET", b"/robots.txt")
        .expect("recherche")
        .expect("robots.txt");
    let bytes = render_response(
        &plan,
        &options(HttpVersion::Http11, ConnectionPolicy::Close, false),
    )
    .expect("rendu robots.txt");
    let expected = format!(
        "HTTP/1.1 200 OK\r\nDate: {}\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: text/plain\r\nContent-Length: 34\r\nConnection: close\r\n\r\nUser-agent: *\nDisallow: /cgi-bin/\n",
        fixed_date()
    );
    assert_eq!(bytes, expected.as_bytes());
    assert_eq!(
        bytes
            .windows(b"Server:".len())
            .filter(|window| *window == b"Server:")
            .count(),
        1
    );
    assert!(
        !bytes
            .windows(b"Transfer-Encoding".len())
            .any(|w| w == b"Transfer-Encoding")
    );
    assert_eq!(
        bytes
            .windows(ROBOTS_BODY.len())
            .filter(|w| *w == ROBOTS_BODY)
            .count(),
        1
    );
}

#[test]
fn fp004_favicon_body_hash_and_length() {
    let rule = apache_rule();
    let evaluation = evaluate_request(
        &rule,
        "GET",
        "/favicon.ico",
        "HTTP/1.1",
        "web-intranet-01",
        80,
    );
    assert_eq!(unmatched_event_count(&evaluation), 1);

    let plan = default_resource_plan(&rule, b"GET", b"/favicon.ico")
        .expect("recherche")
        .expect("favicon.ico");
    assert_eq!(plan.status, 200);
    assert_eq!(sha256_hex(&plan.body), FAVICON_SHA256);
    assert_eq!(plan.body.len(), 198);

    let bytes = render_response(
        &plan,
        &options(HttpVersion::Http11, ConnectionPolicy::Close, false),
    )
    .expect("rendu favicon");
    let body_start = find_subslice(&bytes, b"\r\n\r\n") + 4;
    let header_text = std::str::from_utf8(&bytes[..body_start]).expect("en-tetes ASCII");
    let body = &bytes[body_start..];
    assert_eq!(body, plan.body.as_slice());
    assert_eq!(body.len(), 198);
    assert_eq!(sha256_hex(body), FAVICON_SHA256);
    let expected_headers = format!(
        "HTTP/1.1 200 OK\r\nDate: {}\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: image/x-icon\r\nContent-Length: 198\r\nConnection: close\r\n\r\n",
        fixed_date()
    );
    assert_eq!(header_text, expected_headers);
    assert_eq!(bytes.len(), body_start + 198);
}

#[test]
fn fp006_head_robots_txt_omits_body_but_keeps_full_length() {
    let rule = apache_rule();
    let evaluation = evaluate_request(
        &rule,
        "HEAD",
        "/robots.txt",
        "HTTP/1.1",
        "web-intranet-01",
        80,
    );
    assert_eq!(unmatched_event_count(&evaluation), 1);

    let get_plan = default_resource_plan(&rule, b"GET", b"/robots.txt")
        .expect("recherche")
        .expect("GET robots");
    let head_plan = default_resource_plan(&rule, b"HEAD", b"/robots.txt")
        .expect("recherche")
        .expect("HEAD robots");
    assert_eq!(head_plan, get_plan);

    let get_bytes = render_response(
        &get_plan,
        &options(HttpVersion::Http11, ConnectionPolicy::Close, false),
    )
    .expect("rendu GET");
    let head_bytes = render_response(
        &head_plan,
        &options(HttpVersion::Http11, ConnectionPolicy::Close, true),
    )
    .expect("rendu HEAD");
    let body_start = find_subslice(&get_bytes, b"\r\n\r\n") + 4;
    assert_eq!(&head_bytes[..], &get_bytes[..body_start]);
    assert_eq!(
        head_bytes,
        format!(
            "HTTP/1.1 200 OK\r\nDate: {}\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: text/plain\r\nContent-Length: 34\r\nConnection: close\r\n\r\n",
            fixed_date()
        )
        .into_bytes()
    );
    assert!(
        !head_bytes
            .windows(b"User-agent".len())
            .any(|w| w == b"User-agent")
    );
    assert_eq!(&get_bytes[body_start..], ROBOTS_BODY);
    assert_eq!(head_bytes.len(), body_start);
}
