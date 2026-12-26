//! Tests for `coqui_access_kit::cookie` (`SessionCookie` and `own_page`).

use std::time::Duration;

use coqui_access_kit::cookie::{SessionCookie, own_page};

#[test]
fn cookie_set_and_clear_exact_text_for_each_name_and_option() {
    let host = SessionCookie::new("__Host-session").unwrap();
    assert_eq!(
        host.set("id1.sec1", Duration::from_secs(3600)),
        "__Host-session=id1.sec1; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=3600"
    );
    assert_eq!(
        host.clear(),
        "__Host-session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
    );

    let host_part = SessionCookie::new("__Host-session")
        .unwrap()
        .partitioned()
        .unwrap();
    assert_eq!(
        host_part.set("id1.sec1", Duration::from_secs(60)),
        "__Host-session=id1.sec1; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=60"
    );
    assert_eq!(
        host_part.clear(),
        "__Host-session=; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=0"
    );

    let secure = SessionCookie::new("__Secure-session").unwrap();
    assert_eq!(
        secure.set("id2.sec2", Duration::from_secs(120)),
        "__Secure-session=id2.sec2; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=120"
    );
    assert_eq!(
        secure.clear(),
        "__Secure-session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
    );

    let secure_path = SessionCookie::new("__Secure-session")
        .unwrap()
        .path("/app")
        .unwrap();
    assert_eq!(
        secure_path.set("id2.sec2", Duration::from_secs(120)),
        "__Secure-session=id2.sec2; Path=/app; HttpOnly; Secure; SameSite=Strict; Max-Age=120"
    );
    assert_eq!(
        secure_path.clear(),
        "__Secure-session=; Path=/app; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
    );

    let secure_part = SessionCookie::new("__Secure-session")
        .unwrap()
        .path("/portal")
        .unwrap()
        .partitioned()
        .unwrap();
    assert_eq!(
        secure_part.set("id3.sec3", Duration::from_secs(300)),
        "__Secure-session=id3.sec3; Path=/portal; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=300"
    );
    assert_eq!(
        secure_part.clear(),
        "__Secure-session=; Path=/portal; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=0"
    );
}

#[test]
fn cookie_names_and_paths_refused() {
    for bad_name in [
        "",
        "session",
        "__host-session",
        "__secure-session",
        "__Host-",
        "__Secure-",
        "__Host-a;b",
        "__Host-a=b",
        "__Host-a b",
        "__Host-a\nb",
        "__Secure-a\0b",
    ] {
        assert!(
            SessionCookie::new(bad_name).is_err(),
            "name {bad_name:?} should be refused"
        );
    }

    let host = SessionCookie::new("__Host-session").unwrap();
    assert!(host.clone().path("/app").is_err());
    assert!(host.path("/").is_err());

    for bad_path in ["", "app", "/app;HttpOnly", "/app\r\n", "/app\0"] {
        assert!(
            SessionCookie::new("__Secure-session")
                .unwrap()
                .path(bad_path)
                .is_err(),
            "path {bad_path:?} should be refused"
        );
    }
}

#[test]
fn cookie_read_once_twice_beside_others_and_prefix_names() {
    let cookie = SessionCookie::new("__Host-session").unwrap();

    assert_eq!(
        cookie.read(&[("cookie", b"__Host-session=tok1.sec1")]),
        Some("tok1.sec1")
    );
    assert_eq!(
        cookie.read(&[("Cookie", b"theme=dark; __Host-session=tok1.sec1; lang=en")]),
        Some("tok1.sec1")
    );
    assert_eq!(
        cookie.read(&[("cookie", b"__Host-session2=wrong; __Host-session=tok1.sec1")]),
        Some("tok1.sec1")
    );
    assert_eq!(cookie.read(&[("cookie", b"__Host-session2=wrong")]), None);
    assert_eq!(cookie.read(&[("cookie", b"__Host-sess=wrong")]), None);

    // Twice in one header or across two headers reads as None.
    assert_eq!(
        cookie.read(&[("cookie", b"__Host-session=one; other=1; __Host-session=two")]),
        None
    );
    assert_eq!(
        cookie.read(&[
            ("cookie", b"__Host-session=one"),
            ("Cookie", b"other=1; __Host-session=two"),
        ]),
        None
    );

    // Empty value and non-UTF-8 handling.
    assert_eq!(cookie.read(&[("cookie", b"__Host-session=")]), None);
    assert_eq!(
        cookie.read(&[("cookie", b"__Host-session=; __Host-session=two")]),
        None
    );
    assert_eq!(
        cookie.read(&[("cookie", b"other=\xff; __Host-session=ok")]),
        Some("ok")
    );
    assert_eq!(cookie.read(&[("cookie", b"__Host-session=\xff")]), None);
    assert_eq!(
        cookie.read(&[("x-cookie", b"__Host-session=tok1.sec1")]),
        None
    );
    assert_eq!(cookie.read(&[]), None);
}

#[test]
fn own_page_checks_origin_and_sec_fetch_site() {
    let own = &["https://portal.example", "https://localhost:8443"];

    // Matching origin with Sec-Fetch-Site absent or same-origin.
    assert!(own_page(&[("origin", b"https://portal.example")], own));
    assert!(own_page(
        &[
            ("Origin", b"https://portal.example"),
            ("Sec-Fetch-Site", b"same-origin"),
        ],
        own
    ));
    assert!(own_page(&[("origin", b"https://localhost:8443")], own));

    // Scheme and host are ASCII case-insensitive; default port matches omitted port.
    assert!(own_page(&[("origin", b"HTTPS://PORTAL.EXAMPLE")], own));
    assert!(own_page(&[("origin", b"https://portal.example:443")], own));
    assert!(own_page(
        &[("origin", b"http://[2001:DB8::1]:80")],
        &["http://[2001:db8::1]"]
    ));
    assert!(!own_page(
        &[("origin", b"http://[::1]:80800")],
        &["http://[::1]:8080"]
    ));

    // No Origin, two Origins, or null.
    assert!(!own_page(&[("sec-fetch-site", b"same-origin")], own));
    assert!(!own_page(
        &[
            ("origin", b"https://portal.example"),
            ("Origin", b"https://portal.example"),
        ],
        own
    ));
    assert!(!own_page(&[("origin", b"null")], own));
    assert!(!own_page(&[("origin", b"NULL")], own));

    // Another scheme, another port, or a longer address starting the same.
    assert!(!own_page(&[("origin", b"http://portal.example")], own));
    assert!(!own_page(
        &[("origin", b"https://portal.example:8443")],
        own
    ));
    assert!(!own_page(&[("origin", b"https://localhost")], own));
    assert!(!own_page(&[("origin", b"https://localhost:9443")], own));
    assert!(!own_page(
        &[("origin", b"https://portal.example.evil")],
        own
    ));
    assert!(!own_page(&[("origin", b"https://localhost:84430")], own));
    assert!(!own_page(
        &[("origin", b"https://portal.example/login")],
        own
    ));

    // Sec-Fetch-Site values: only same-origin (or absent) is allowed.
    for rejected in ["same-site", "cross-site", "none", "", "bogus"] {
        assert!(
            !own_page(
                &[
                    ("origin", b"https://portal.example"),
                    ("sec-fetch-site", rejected.as_bytes()),
                ],
                own
            ),
            "Sec-Fetch-Site={rejected:?} should be rejected"
        );
    }
    assert!(!own_page(
        &[
            ("origin", b"https://portal.example"),
            ("sec-fetch-site", b"same-origin"),
            ("Sec-Fetch-Site", b"same-origin"),
        ],
        own
    ));
}

#[test]
fn a_cookie_for_plain_http_has_no_secure_and_keeps_the_rest() {
    let plain = SessionCookie::over_plain_http("session").unwrap();
    assert!(plain.is_plain_http());
    assert_eq!(
        plain.set("id1.sec1", Duration::from_secs(3600)),
        "session=id1.sec1; Path=/; HttpOnly; SameSite=Strict; Max-Age=3600"
    );
    assert_eq!(
        plain.clear(),
        "session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    );
    assert_eq!(
        plain.read(&[("cookie", b"a=1; session=tok.en")]),
        Some("tok.en")
    );
    assert_eq!(plain.read(&[("cookie", b"session=a; session=b")]), None);
    assert!(
        plain
            .clone()
            .path("/app")
            .unwrap()
            .clear()
            .contains("; Path=/app; ")
    );
    assert!(plain.partitioned().is_err(), "partitioned needs Secure");
    for secure in ["__Host-session", "__Secure-session"] {
        assert!(!SessionCookie::new(secure).unwrap().is_plain_http());
    }
}

#[test]
fn a_cookie_for_plain_http_takes_no_prefix_that_needs_secure() {
    for bad in [
        "__Host-session",
        "__Secure-session",
        "__host-session",
        "__HOST-session",
        "__secure-session",
        "__SeCuRe-",
        "__Host-",
        "",
        "a b",
        "a;b",
        "a=b",
        "é",
        "__Hosé",
    ] {
        assert!(
            SessionCookie::over_plain_http(bad).is_err(),
            "name {bad:?} should be refused"
        );
    }
    for good in ["s", "__Host", "__Securely", "app__Host-session"] {
        SessionCookie::over_plain_http(good).unwrap();
    }
}

#[test]
fn own_page_takes_a_page_served_over_plain_http() {
    let own = &["http://192.0.2.10:8080", "http://[2001:db8::1]:8080"];
    // What a browser sends over plain HTTP: `Origin`, and no `Sec-Fetch-Site`.
    assert!(own_page(&[("origin", b"http://192.0.2.10:8080")], own));
    assert!(own_page(&[("origin", b"http://[2001:db8::1]:8080")], own));
    for other in [
        &b"http://192.0.2.10"[..],
        b"http://192.0.2.10:8081",
        b"https://192.0.2.10:8080",
        b"http://192.0.2.11:8080",
    ] {
        assert!(!own_page(&[("origin", other)], own), "{other:?}");
    }
}

#[test]
fn two_cookies_under_one_prefix_never_read_each_other() {
    let secure = SessionCookie::new("__Secure-app")
        .unwrap()
        .path("/app")
        .unwrap();
    let plain = SessionCookie::over_plain_http("app")
        .unwrap()
        .path("/app")
        .unwrap();
    let lasts = Duration::from_secs(60);
    assert_eq!(
        secure.set("t", lasts),
        "__Secure-app=t; Path=/app; HttpOnly; Secure; SameSite=Strict; Max-Age=60"
    );
    assert_eq!(
        plain.set("t", lasts),
        "app=t; Path=/app; HttpOnly; SameSite=Strict; Max-Age=60"
    );
    assert_eq!(
        plain.clear(),
        "app=; Path=/app; HttpOnly; SameSite=Strict; Max-Age=0"
    );

    let both: [(&str, &[u8]); 1] = [("cookie", b"app=over-plain; __Secure-app=over-tls")];
    assert_eq!(secure.read(&both), Some("over-tls"));
    assert_eq!(plain.read(&both), Some("over-plain"));
    assert_eq!(secure.read(&[("cookie", b"app=over-plain")]), None);
    assert_eq!(plain.read(&[("cookie", b"__Secure-app=over-tls")]), None);
}
