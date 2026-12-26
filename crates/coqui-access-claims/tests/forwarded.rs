//! Who a proxied request comes from, with certificates made at test time.

use std::net::IpAddr;

use coqui_access::Limit;
use coqui_access_claims::forwarded::{
    Caller, CertificateEncoding, Forwarded, PeerTrust, Presented, Proxies, ProxyTrust, Scheme,
    TrustError,
};
use data_encoding::BASE64;
use percent_encoding::{AsciiSet, CONTROLS, NON_ALPHANUMERIC, utf8_percent_encode};
use rcgen::{CertificateParams, DnType, KeyPair};

const PROXY: &str = "10.0.0.1";
const NETWORK: &str = "192.0.2.0/28";
const CLIENT: &str = "203.0.113.9";

struct Client {
    pem: String,
    der: Vec<u8>,
}

fn client(name: &str) -> Client {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    let certificate = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
    Client {
        pem: certificate.pem(),
        der: certificate.der().to_vec(),
    }
}

fn base64(client: &Client) -> String {
    BASE64.encode(&client.der)
}

/// Percent-encoded as nginx's `$ssl_client_escaped_cert` writes it.
fn url(text: &str) -> String {
    utf8_percent_encode(text, NON_ALPHANUMERIC).to_string()
}

fn address(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

fn trust() -> ProxyTrust {
    let mut trust = ProxyTrust::default();
    trust.trusted = vec![PROXY.to_owned(), NETWORK.to_owned()];
    trust.certificate_header = Some("X-Client-Cert".to_owned());
    trust.subject_header = Some("X-Client-Subject".to_owned());
    trust.certificate_verified = true;
    trust
}

fn proxies() -> Proxies {
    Proxies::new(&trust(), &[]).unwrap()
}

fn with_encoding(encoding: CertificateEncoding) -> Proxies {
    let mut trust = trust();
    trust.certificate_encoding = encoding;
    Proxies::new(&trust, &[]).unwrap()
}

fn read(proxies: &Proxies, headers: &[(&str, &[u8])]) -> Caller {
    proxies.read(PeerTrust::Address(PROXY.parse().unwrap()), headers)
}

fn certificate(proxies: &Proxies, value: &[u8]) -> Forwarded {
    read(proxies, &[("x-client-cert", value)]).certificate
}

fn leaf_of(forwarded: Forwarded) -> Box<Presented> {
    let Forwarded::Certificate(presented) = forwarded else {
        panic!("a certificate was expected, not {forwarded:?}");
    };
    presented
}

fn walk(headers: &[(&str, &[u8])]) -> Option<IpAddr> {
    read(&proxies(), headers).address
}

#[test]
fn nothing_is_believed_from_an_untrusted_peer() {
    let one = base64(&client("One"));
    let sent: [(&str, &[u8]); 3] = [
        ("x-forwarded-for", b"10.1.1.1"),
        ("x-client-cert", one.as_bytes()),
        ("x-client-subject", b"CN=One"),
    ];
    let stranger = proxies().read(PeerTrust::Address(address(CLIENT).unwrap()), &sent);
    assert_eq!(
        stranger,
        Caller {
            address: address(CLIENT),
            scheme: None,
            host: None,
            certificate: Forwarded::Absent,
            subject: None,
            believed: false,
        }
    );
    let nobody = proxies().read(PeerTrust::Untrusted, &sent);
    assert_eq!(nobody, Caller::default());
    assert!(!nobody.believed && nobody.address.is_none());
}

#[test]
fn a_proxy_without_the_secret_is_believed_no_more_than_a_stranger() {
    let mut settings = trust();
    settings.secret_header = Some("X-Proxy-Secret".to_owned());
    let proxies = Proxies::new(&settings, &[b"first", b"second"]).unwrap();
    let from = PeerTrust::Address(address(PROXY).unwrap());
    let with = |secret: Option<&[u8]>| {
        let mut headers: Vec<(&str, &[u8])> = vec![
            ("x-forwarded-for", CLIENT.as_bytes()),
            ("x-client-subject", b"CN=One"),
        ];
        if let Some(secret) = secret {
            headers.push(("x-proxy-secret", secret));
        }
        proxies.read(from, &headers)
    };
    let refused: [Option<&[u8]>; 5] = [
        None,
        Some(b"wrong"),
        Some(b"firs"),
        Some(b"first-"),
        Some(b""),
    ];
    for refused in refused {
        let caller = with(refused);
        assert!(!caller.believed, "{refused:?}");
        assert_eq!(caller.address, address(PROXY), "the peer's own address");
        assert_eq!(caller.certificate, Forwarded::Absent);
        assert_eq!(caller.subject, None);
    }
    for accepted in [&b"first"[..], b"second"] {
        let caller = with(Some(accepted));
        assert!(caller.believed, "either secret is accepted");
        assert_eq!(caller.address, address(CLIENT));
        assert_eq!(caller.subject.as_deref(), Some("CN=One"));
    }
    let twice: [(&str, &[u8]); 3] = [
        ("x-proxy-secret", b"first"),
        ("X-Proxy-Secret", b"first"),
        ("x-forwarded-for", CLIENT.as_bytes()),
    ];
    assert!(!proxies.read(from, &twice).believed, "a secret sent twice");
    let trusted = proxies.read(
        PeerTrust::Trusted,
        &[("x-forwarded-for", CLIENT.as_bytes())],
    );
    assert!(!trusted.believed && trusted.address.is_none());
    let trusted = proxies.read(PeerTrust::Trusted, &[("x-proxy-secret", b"second")]);
    assert!(trusted.believed, "a trusted socket still sends the secret");
    let stranger = proxies.read(
        PeerTrust::Address(address(CLIENT).unwrap()),
        &[("x-proxy-secret", b"first")],
    );
    assert!(
        !stranger.believed,
        "the secret does not make a stranger a proxy"
    );
}

#[test]
fn a_secret_may_be_any_bytes() {
    let mut settings = trust();
    settings.secret_header = Some("x-proxy-secret".to_owned());
    let secret: &[u8] = &[0xff, 0x00, 0xfe, b'k'];
    let proxies = Proxies::new(&settings, &[secret]).unwrap();
    let caller = read(&proxies, &[("x-proxy-secret", secret)]);
    assert!(caller.believed);
}

#[test]
fn a_trusted_socket_needs_no_address() {
    let caller = proxies().read(
        PeerTrust::Trusted,
        &[("x-forwarded-for", CLIENT.as_bytes())],
    );
    assert!(caller.believed);
    assert_eq!(caller.address, address(CLIENT));
    assert_eq!(
        PeerTrust::parse(Some("10.0.0.1:8080")),
        PeerTrust::Address(address(PROXY).unwrap())
    );
    assert_eq!(
        PeerTrust::parse(Some("[::ffff:10.0.0.1]:443")),
        PeerTrust::Address(address("::ffff:10.0.0.1").unwrap())
    );
    assert_eq!(PeerTrust::parse(Some("proxy.lan")), PeerTrust::Untrusted);
    assert_eq!(PeerTrust::parse(None), PeerTrust::Untrusted);
}

#[test]
fn the_client_is_the_first_hop_from_the_right_that_is_no_trusted_proxy() {
    let list = |text: &str| walk(&[("X-Forwarded-For", text.as_bytes())]);
    assert_eq!(list(CLIENT), address(CLIENT), "one proxy");
    assert_eq!(
        list("10.1.1.1, 203.0.113.9"),
        address(CLIENT),
        "what stands further left is the client's own text"
    );
    assert_eq!(
        list("203.0.113.9, 192.0.2.3, 10.0.0.1"),
        address(CLIENT),
        "two trusted proxies in a row"
    );
    assert_eq!(list("10.1.1.1, 198.51.100.7, 203.0.113.9"), address(CLIENT));
    assert_eq!(
        walk(&[
            ("x-forwarded-for", b"10.1.1.1"),
            ("x-forwarded-for", b"203.0.113.9")
        ]),
        address(CLIENT),
        "a repeated header is one list, in order"
    );
    assert_eq!(
        walk(&[
            ("x-forwarded-for", b"203.0.113.9, 192.0.2.3"),
            ("X-FORWARDED-FOR", b"10.0.0.1"),
        ]),
        address(CLIENT),
        "the walk passes from one header to the one before"
    );
}

#[test]
fn a_hop_that_does_not_read_gives_no_address() {
    for list in [
        "203.0.113.9, unknown",
        "203.0.113.9,",
        "",
        ",",
        "203.0.113.9, 192.0.2.3, garbage",
        "garbage, 10.0.0.1",
        "203.0.113.9/32",
        "203.0.113.9:",
        "203.0.113.9:65536",
        "203.0.113.9:+80",
        "203.0.113.9:http",
        "203.0.113.9:_hidden",
        "[203.0.113.9]:80",
        "[2001:db8::1",
        "[2001:db8::1]x",
        "[2001:db8::1]:",
    ] {
        assert_eq!(
            walk(&[("x-forwarded-for", list.as_bytes())]),
            None,
            "{list:?}"
        );
    }
    assert_eq!(
        walk(&[("x-forwarded-for", b"203.0.113.9, \xff\xfe")]),
        None,
        "bytes that are not text, met on the walk"
    );
    assert_eq!(
        walk(&[
            ("x-forwarded-for", b"\xff"),
            ("x-forwarded-for", b"10.0.0.1")
        ]),
        None,
        "the header before is met after a trusted hop"
    );
}

#[test]
fn garbage_further_left_than_the_answer_changes_nothing() {
    for list in [
        "garbage, 203.0.113.9",
        "not an address,, 203.0.113.9, 192.0.2.3",
        "999.1.1.1, ::zz, 203.0.113.9",
    ] {
        assert_eq!(
            walk(&[("x-forwarded-for", list.as_bytes())]),
            address(CLIENT),
            "{list:?}"
        );
    }
    assert_eq!(
        walk(&[
            ("x-forwarded-for", b"\xff\xfe"),
            ("x-forwarded-for", b"203.0.113.9")
        ]),
        address(CLIENT),
        "a header before the answer's that is not text"
    );
    assert_eq!(
        walk(&[
            ("x-forwarded-for", b"garbage"),
            ("x-forwarded-for", b"nonsense, 203.0.113.9"),
            ("x-forwarded-for", b"192.0.2.3"),
        ]),
        address(CLIENT)
    );
}

#[test]
fn every_hop_trusted_or_no_header_gives_no_address() {
    assert_eq!(walk(&[("x-forwarded-for", b"192.0.2.3, 10.0.0.1")]), None);
    assert_eq!(
        walk(&[("x-forwarded-for", b"10.0.0.1")]),
        None,
        "never the proxy's own"
    );
    assert_eq!(walk(&[]), None);
    assert_eq!(
        walk(&[("x-real-ip", CLIENT.as_bytes())]),
        None,
        "another header"
    );
}

#[test]
fn another_address_header_may_be_named() {
    let mut settings = trust();
    settings.address_header = "X-Real-IP".to_owned();
    let proxies = Proxies::new(&settings, &[]).unwrap();
    let headers: [(&str, &[u8]); 2] = [
        ("x-real-ip", CLIENT.as_bytes()),
        ("x-forwarded-for", b"10.9.9.9"),
    ];
    assert_eq!(read(&proxies, &headers).address, address(CLIENT));
}

#[test]
fn a_mapped_address_is_the_ipv4_address_everywhere() {
    let mut settings = trust();
    settings.trusted = vec![
        "::ffff:10.0.0.1".to_owned(),
        "::ffff:192.0.2.0/124".to_owned(),
        "::ffff:172.16.0.0/108".to_owned(),
    ];
    let mapped = Proxies::new(&settings, &[]).unwrap();
    let plain = proxies();
    for proxies in [&mapped, &plain] {
        for peer in [
            "10.0.0.1",
            "::ffff:10.0.0.1",
            "192.0.2.5",
            "::ffff:192.0.2.5",
        ] {
            let caller = proxies.read(PeerTrust::Address(peer.parse().unwrap()), &[]);
            assert!(caller.believed, "{peer} as the peer");
        }
        for peer in [
            "10.0.0.2",
            "::ffff:10.0.0.2",
            "192.0.2.16",
            "::ffff:192.0.2.16",
            "::1",
        ] {
            let caller = proxies.read(PeerTrust::Address(peer.parse().unwrap()), &[]);
            assert!(!caller.believed, "{peer} as the peer");
        }
        let as_hop = |text: &str| {
            proxies
                .read(PeerTrust::Trusted, &[("x-forwarded-for", text.as_bytes())])
                .address
        };
        assert_eq!(as_hop("203.0.113.9, ::ffff:10.0.0.1"), address(CLIENT));
        assert_eq!(
            as_hop("203.0.113.9, ::ffff:192.0.2.3, 10.0.0.1"),
            address(CLIENT)
        );
        assert_eq!(as_hop("::ffff:192.0.2.3, ::ffff:10.0.0.1"), None);
        assert_eq!(as_hop("::ffff:192.0.2.200"), address("192.0.2.200"));
        assert_eq!(
            as_hop("::ffff:203.0.113.9"),
            address(CLIENT),
            "the answer is the IPv4 address"
        );
        assert!(matches!(as_hop("::ffff:203.0.113.9"), Some(IpAddr::V4(_))));
    }
    assert!(
        mapped
            .read(
                PeerTrust::Address("::ffff:172.16.9.9".parse().unwrap()),
                &[]
            )
            .believed,
        "a mapped network of prefix 108 is the IPv4 network of prefix 12"
    );
    let own = plain.read(
        PeerTrust::Address("::ffff:203.0.113.9".parse().unwrap()),
        &[],
    );
    assert!(
        matches!(own.address, Some(IpAddr::V4(_))),
        "the peer's own, as IPv4"
    );
    assert_eq!(own.address, address(CLIENT));
}

#[test]
fn a_certificate_is_read_in_every_encoding_it_comes_in() {
    let (leaf, issuer) = (client("Leaf"), client("Issuer"));
    let one = [leaf.der.clone()];
    let two = [leaf.der.clone(), issuer.der.clone()];
    let pem_one = leaf.pem.clone();
    let pem_two = format!("{}{}", leaf.pem, issuer.pem);
    let der_one = base64(&leaf);
    let der_two = format!("{},{}", base64(&leaf), base64(&issuer));
    let spaced_der = format!("{} , {}", base64(&leaf), base64(&issuer));
    let tabbed = |pem: &str| pem.trim().replace('\n', "\n\t");
    let tabs = |pem: &str| pem.trim().replace('\n', "\t");
    let spaces = |pem: &str| pem.trim().replace('\n', " ");
    let blocks_joined = |sep: &str| format!("{}{sep}{}", spaces(&leaf.pem), spaces(&issuer.pem));
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, String, &[Vec<u8>], &[CertificateEncoding])> = vec![
        (
            "base64 DER",
            der_one,
            &one,
            &[CertificateEncoding::Auto, CertificateEncoding::DerBase64],
        ),
        (
            "base64 DER chain",
            der_two,
            &two,
            &[CertificateEncoding::Auto, CertificateEncoding::DerBase64],
        ),
        (
            "spaced base64 DER chain",
            spaced_der,
            &two,
            &[CertificateEncoding::Auto, CertificateEncoding::DerBase64],
        ),
        (
            "percent-encoded PEM",
            url(&pem_one),
            &one,
            &[CertificateEncoding::Auto, CertificateEncoding::PemUrl],
        ),
        (
            "percent-encoded PEM chain",
            url(&pem_two),
            &two,
            &[CertificateEncoding::Auto, CertificateEncoding::PemUrl],
        ),
        (
            "PEM folded by tabs",
            tabs(&pem_one),
            &one,
            &[CertificateEncoding::Auto, CertificateEncoding::PemUrl],
        ),
        (
            "PEM with tab-indented lines",
            tabbed(&pem_one),
            &one,
            &[CertificateEncoding::Auto, CertificateEncoding::PemUrl],
        ),
        (
            "PEM folded by spaces",
            spaces(&pem_one),
            &one,
            &[CertificateEncoding::Auto, CertificateEncoding::PemUrl],
        ),
        (
            "PEM chain folded by tabs",
            format!("{}\t{}", tabs(&leaf.pem), tabs(&issuer.pem)),
            &two,
            &[CertificateEncoding::Auto, CertificateEncoding::PemUrl],
        ),
        (
            "PEM chain folded by spaces",
            blocks_joined(" "),
            &two,
            &[CertificateEncoding::Auto, CertificateEncoding::PemUrl],
        ),
        (
            "plain PEM chain",
            pem_two.clone(),
            &two,
            &[CertificateEncoding::Auto, CertificateEncoding::PemUrl],
        ),
        (
            "Envoy's header",
            format!(
                "By=spiffe://proxy;Hash=00;Cert=\"{}\";Subject=\"CN=Leaf\"",
                url(&pem_one)
            ),
            &one,
            &[CertificateEncoding::Xfcc],
        ),
        (
            "Envoy's header, unquoted",
            format!("Cert={}", url(&pem_one)),
            &one,
            &[CertificateEncoding::Xfcc],
        ),
        (
            "Envoy's last element",
            format!(
                "Cert=\"{}\",By=x;Cert=\"{}\"",
                url(&issuer.pem),
                url(&pem_one)
            ),
            &one,
            &[CertificateEncoding::Xfcc],
        ),
    ];
    for (what, value, chain, encodings) in cases {
        for encoding in encodings {
            let found = certificate(&with_encoding(*encoding), value.as_bytes());
            let found = leaf_of(found);
            assert_eq!(found.chain, chain, "{what} as {encoding:?}");
            assert_eq!(found.leaf.subject.text, "CN=Leaf", "{what} as {encoding:?}");
        }
    }
}

#[test]
fn a_plus_in_percent_encoded_base64_is_left_alone() {
    // A proxy that leaves `+`, `/` and `=` as they are and escapes the rest.
    const KEEP: &AsciiSet = &CONTROLS.add(b' ').add(b'%').add(b'-').add(b'\n');
    let one = (0..50)
        .map(|_| client("Plus"))
        .find(|one| one.pem.contains('+'))
        .expect("a certificate whose PEM holds a `+`");
    let escaped = utf8_percent_encode(&one.pem, KEEP).to_string();
    assert!(escaped.contains('+') && escaped.contains('%'));
    for encoding in [CertificateEncoding::Auto, CertificateEncoding::PemUrl] {
        let found = leaf_of(certificate(&with_encoding(encoding), escaped.as_bytes()));
        assert_eq!(found.chain, std::slice::from_ref(&one.der), "{encoding:?}");
    }
}

#[test]
fn the_default_encoding_is_told_by_content_and_never_reads_envoys_header() {
    assert_eq!(CertificateEncoding::default(), CertificateEncoding::Auto);
    assert_eq!(
        ProxyTrust::default().certificate_encoding,
        CertificateEncoding::Auto
    );
    let one = client("One");
    let envoy = format!("By=spiffe://proxy;Cert=\"{}\"", url(&one.pem));
    assert_eq!(
        certificate(&proxies(), envoy.as_bytes()),
        Forwarded::Unreadable
    );
    for bare in [
        format!("Cert={}", url(&one.pem)),
        format!("Cert=\"{}\"", url(&one.pem)),
    ] {
        assert_eq!(
            certificate(&proxies(), bare.as_bytes()),
            Forwarded::Unreadable
        );
    }
    let named = certificate(&with_encoding(CertificateEncoding::Xfcc), envoy.as_bytes());
    assert_eq!(leaf_of(named).chain, std::slice::from_ref(&one.der));
}

#[test]
fn a_header_that_is_no_chain_is_unreadable_and_never_absent() {
    let (one, two) = (client("One"), client("Two"));
    let garbage_pem = |first: &Client| {
        format!(
            "{}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            first.pem
        )
    };
    let nine = vec![base64(&one); 9].join(",");
    let nine_pem = one.pem.repeat(9);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not UTF-8", vec![0xff, 0xfe, 0xfd]),
        (
            "not UTF-8 after a good chain",
            [base64(&one).as_bytes(), b",\xff"].concat(),
        ),
        ("too long", vec![b'A'; 16_385]),
        ("nine certificates", nine.into_bytes()),
        ("nine PEM certificates", nine_pem.into_bytes()),
        (
            "a second certificate that is garbage",
            format!("{},AAAA", base64(&one)).into_bytes(),
        ),
        (
            "a second PEM block that is garbage",
            garbage_pem(&one).into_bytes(),
        ),
        (
            "a percent-encoded second block that is garbage",
            url(&garbage_pem(&one)).into_bytes(),
        ),
        (
            "a garbage first certificate",
            format!("AAAA,{}", base64(&two)).into_bytes(),
        ),
        (
            "a trailing comma",
            format!("{},", base64(&one)).into_bytes(),
        ),
        ("text that is no certificate", b"hello world".to_vec()),
        ("base64 that is no certificate", b"AAAA".to_vec()),
        (
            "a PEM with no end",
            b"-----BEGIN CERTIFICATE-----\nAAAA".to_vec(),
        ),
        (
            "text before a PEM",
            format!("hello {}", one.pem).into_bytes(),
        ),
        (
            "text after a PEM",
            format!("{} hello", one.pem).into_bytes(),
        ),
        (
            "text between PEMs",
            format!("{}hello{}", one.pem, two.pem).into_bytes(),
        ),
        (
            "a key and no certificate",
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----".to_vec(),
        ),
        (
            "a broken escape",
            format!("{}%zz", url(&one.pem)).into_bytes(),
        ),
        (
            "a certificate and a trailing byte",
            BASE64
                .encode(&[one.der.clone(), vec![0]].concat())
                .into_bytes(),
        ),
    ];
    for encoding in [
        CertificateEncoding::Auto,
        CertificateEncoding::PemUrl,
        CertificateEncoding::DerBase64,
        CertificateEncoding::Xfcc,
    ] {
        let reader = with_encoding(encoding);
        for (what, value) in &cases {
            assert_eq!(
                certificate(&reader, value),
                Forwarded::Unreadable,
                "{what} as {encoding:?}"
            );
        }
        let (good, again) = (base64(&one), base64(&two));
        let twice: [(&str, &[u8]); 2] = [
            ("x-client-cert", good.as_bytes()),
            ("X-Client-Cert", again.as_bytes()),
        ];
        assert_eq!(
            read(&reader, &twice).certificate,
            Forwarded::Unreadable,
            "sent twice"
        );
        let same: [(&str, &[u8]); 2] = [
            ("x-client-cert", good.as_bytes()),
            ("x-client-cert", good.as_bytes()),
        ];
        assert_eq!(
            read(&reader, &same).certificate,
            Forwarded::Unreadable,
            "sent twice, alike"
        );
    }
    for (value, encoding) in [
        (url(&one.pem), CertificateEncoding::DerBase64),
        (base64(&one), CertificateEncoding::PemUrl),
        (base64(&one), CertificateEncoding::Xfcc),
    ] {
        assert_eq!(
            certificate(&with_encoding(encoding), value.as_bytes()),
            Forwarded::Unreadable,
            "{encoding:?} reads no other encoding"
        );
    }
}

#[test]
fn no_header_or_an_empty_one_is_absent() {
    for encoding in [
        CertificateEncoding::Auto,
        CertificateEncoding::PemUrl,
        CertificateEncoding::DerBase64,
        CertificateEncoding::Xfcc,
    ] {
        let reader = with_encoding(encoding);
        assert_eq!(read(&reader, &[]).certificate, Forwarded::Absent);
        assert_eq!(certificate(&reader, b""), Forwarded::Absent);
        assert_eq!(certificate(&reader, b"  \t"), Forwarded::Absent);
    }
    let mut settings = trust();
    settings.certificate_header = None;
    let none = Proxies::new(&settings, &[]).unwrap();
    let one = client("One");
    assert_eq!(
        certificate(&none, base64(&one).as_bytes()),
        Forwarded::Absent
    );
}

#[test]
fn the_limits_are_defaults_a_caller_can_change() {
    let one = client("One");
    let nine = vec![base64(&one); 9].join(",");
    let eight = vec![base64(&one); 8].join(",");
    assert_eq!(
        leaf_of(certificate(&proxies(), eight.as_bytes()))
            .chain
            .len(),
        8
    );
    assert_eq!(
        certificate(&proxies(), nine.as_bytes()),
        Forwarded::Unreadable
    );
    let mut settings = trust();
    settings.max_certificates = Limit::UNBOUNDED;
    let unbounded = Proxies::new(&settings, &[]).unwrap();
    assert_eq!(
        leaf_of(certificate(&unbounded, nine.as_bytes()))
            .chain
            .len(),
        9
    );
    settings.max_certificates = Limit::at(2);
    let two = Proxies::new(&settings, &[]).unwrap();
    assert_eq!(certificate(&two, eight.as_bytes()), Forwarded::Unreadable);
    assert_eq!(certificate(&two, nine.as_bytes()), Forwarded::Unreadable);
    assert_eq!(
        leaf_of(certificate(&two, base64(&one).as_bytes()))
            .chain
            .len(),
        1
    );
    settings.max_certificates = Limit::at(8);
    settings.max_certificate_bytes = Limit::at(64);
    let short = Proxies::new(&settings, &[]).unwrap();
    assert_eq!(
        certificate(&short, base64(&one).as_bytes()),
        Forwarded::Unreadable
    );
    settings.max_certificate_bytes = Limit::UNBOUNDED;
    let long = Proxies::new(&settings, &[]).unwrap();
    assert_eq!(
        leaf_of(certificate(
            &long,
            vec![base64(&one); 8].join(",").as_bytes()
        ))
        .chain
        .len(),
        8
    );
}

#[test]
fn a_subject_is_read_unless_sent_twice_or_not_text() {
    let subject = |headers: &[(&str, &[u8])]| read(&proxies(), headers).subject;
    assert_eq!(
        subject(&[("X-Client-Subject", b"  CN=Doe,O=Ops ")]).as_deref(),
        Some("CN=Doe,O=Ops")
    );
    assert_eq!(subject(&[]), None);
    assert_eq!(subject(&[("x-client-subject", b"")]), None);
    assert_eq!(
        subject(&[("x-client-subject", b"CN=A"), ("x-client-subject", b"CN=B")]),
        None,
        "sent twice"
    );
    assert_eq!(
        subject(&[("x-client-subject", b"CN=\xff")]),
        None,
        "not text"
    );
    let mut settings = trust();
    settings.subject_header = None;
    let without = Proxies::new(&settings, &[]).unwrap();
    assert_eq!(
        read(&without, &[("x-client-subject", b"CN=A")]).subject,
        None
    );
}

#[test]
fn the_fingerprint_is_the_one_the_claims_carry() {
    let (one, two) = (client("One"), client("Two"));
    let value = format!("{},{}", base64(&one), base64(&two));
    let found = leaf_of(certificate(&proxies(), value.as_bytes()));
    let claims = coqui_access_claims::of_certificate(&one.der).unwrap();
    assert_eq!(claims.get("fingerprint"), [found.fingerprint()]);
    assert!(found.fingerprint().starts_with("sha256:"));
    assert!(found.expired(found.leaf.not_after + 1));
    assert!(found.expired(found.leaf.not_before - 1));
    assert!(!found.expired(found.leaf.not_before));
    assert!(!found.expired(found.leaf.not_after));
}

#[test]
fn a_policy_that_trusts_everyone_or_names_no_header_is_refused_by_key_and_entry() {
    let refused = |change: &dyn Fn(&mut ProxyTrust), secrets: &[&[u8]]| {
        let mut settings = ProxyTrust::default();
        change(&mut settings);
        Proxies::new(&settings, secrets)
            .expect_err("refused")
            .to_string()
    };
    for entry in [
        "any",
        "ANY",
        "0.0.0.0/0",
        "::/0",
        "::ffff:0.0.0.0/96",
        "::ffff:10.0.0.0/24",
        "10.0.0.0/33",
        "proxy.lan",
        "",
        "10.0.0.1, 10.0.0.2",
    ] {
        let why = refused(
            &|settings| settings.trusted = vec!["10.0.0.1".to_owned(), entry.to_owned()],
            &[],
        );
        assert!(
            why.contains("`trusted`") && why.contains(&format!("`{entry}`")),
            "{entry}: {why}"
        );
    }
    for name in ["forwarded", "Forwarded", "FORWARDED", " forwarded "] {
        for key in ["scheme_header", "host_header"] {
            let why = refused(
                &|settings| {
                    settings.address_header = name.to_owned();
                    let header = Some("x-forwarded-proto".to_owned());
                    match key {
                        "scheme_header" => settings.scheme_header = header,
                        _ => settings.host_header = header,
                    }
                },
                &[],
            );
            assert!(
                why.contains(key) && why.contains("forwarded"),
                "{name} with {key}: {why}"
            );
        }
    }
    for name in ["no header", "", "x@y", "x:y", "é"] {
        for key in [
            "address_header",
            "scheme_header",
            "host_header",
            "certificate_header",
            "subject_header",
            "secret_header",
        ] {
            let why = refused(
                &|settings| match key {
                    "address_header" => settings.address_header = name.to_owned(),
                    "scheme_header" => settings.scheme_header = Some(name.to_owned()),
                    "host_header" => settings.host_header = Some(name.to_owned()),
                    "certificate_header" => settings.certificate_header = Some(name.to_owned()),
                    "subject_header" => settings.subject_header = Some(name.to_owned()),
                    _ => settings.secret_header = Some(name.to_owned()),
                },
                &[],
            );
            assert!(
                why.contains(key) && why.contains(&format!("`{name}`")),
                "{key} {name:?}: {why}"
            );
        }
    }
    let why = refused(
        &|settings| settings.secret_header = Some("x-secret".to_owned()),
        &[],
    );
    assert!(
        why.contains("secret_header") && why.contains("no secret"),
        "{why}"
    );
    let why = refused(&|_| {}, &[b"hunter2"]);
    assert!(
        why.contains("secret_header") && !why.contains("hunter2"),
        "{why}"
    );
    let why = refused(
        &|settings| settings.secret_header = Some("x-secret".to_owned()),
        &[b"fine", b""],
    );
    assert!(why.contains("secret") && why.contains("empty"), "{why}");
    for good in [
        "10.0.0.0/8",
        "::1",
        "2001:db8::/32",
        "::ffff:10.0.0.0/104",
        "192.0.2.1",
    ] {
        let mut settings = ProxyTrust::default();
        settings.trusted = vec![good.to_owned()];
        Proxies::new(&settings, &[]).unwrap_or_else(|why| panic!("{good}: {why}"));
    }
}

#[test]
fn the_default_trusts_nobody() {
    let nobody = Proxies::new(&ProxyTrust::default(), &[]).unwrap();
    let caller = nobody.read(
        PeerTrust::Address(address(PROXY).unwrap()),
        &[("x-forwarded-for", CLIENT.as_bytes())],
    );
    assert!(!caller.believed);
    assert_eq!(caller.address, address(PROXY));
    assert_eq!(ProxyTrust::default().address_header, "x-forwarded-for");
}

#[test]
fn debug_holds_no_secret() {
    let mut settings = trust();
    settings.secret_header = Some("x-proxy-secret".to_owned());
    let proxies = Proxies::new(&settings, &[b"hunter2-secret", b"another-secret"]).unwrap();
    let shown = format!("{proxies:?}");
    assert!(
        shown.contains("Proxies") && shown.contains("x-proxy-secret"),
        "{shown}"
    );
    for secret in [
        "hunter2",
        "another-secret",
        &BASE64.encode(b"hunter2-secret"),
    ] {
        assert!(!shown.contains(secret), "{shown}");
    }
    let alternate = format!("{proxies:#?}");
    assert!(
        !alternate.contains("hunter2") && !alternate.contains("another"),
        "{alternate}"
    );
}

fn refusal(change: impl Fn(&mut ProxyTrust), secrets: &[&[u8]]) -> TrustError {
    let mut settings = ProxyTrust::default();
    change(&mut settings);
    Proxies::new(&settings, secrets).expect_err("refused")
}

#[test]
fn a_refusal_names_the_key_the_entry_and_the_reason() {
    let error = refusal(
        |s| s.trusted = vec!["10.0.0.1".to_owned(), "0.0.0.0/0".to_owned()],
        &[],
    );
    assert_eq!(error.key(), "trusted");
    assert_eq!(error.entry(), Some("0.0.0.0/0"));
    assert!(!error.reason().is_empty());
    let shown = error.to_string();
    assert!(
        shown.contains("trusted") && shown.contains("0.0.0.0/0") && shown.contains(error.reason()),
        "{shown}"
    );

    let error = refusal(
        |s| {
            s.address_header = "Forwarded".to_owned();
            s.host_header = Some("X-Forwarded-Host".to_owned());
        },
        &[],
    );
    assert_eq!(
        (error.key(), error.entry()),
        ("host_header", Some("X-Forwarded-Host"))
    );

    let error = refusal(|s| s.certificate_header = Some("no header".to_owned()), &[]);
    assert_eq!(
        (error.key(), error.entry()),
        ("certificate_header", Some("no header"))
    );
}

#[test]
fn a_missing_or_empty_secret_names_the_key_only_and_no_secret_is_quoted() {
    let error = refusal(|s| s.secret_header = Some("x-secret".to_owned()), &[]);
    assert_eq!((error.key(), error.entry()), ("secret_header", None));
    let error = refusal(|_| {}, &[b"hunter2"]);
    assert_eq!((error.key(), error.entry()), ("secret_header", None));
    assert!(!error.to_string().contains("hunter2"));
    let error = refusal(
        |s| s.secret_header = Some("x-secret".to_owned()),
        &[b"hunter2", b""],
    );
    assert_eq!((error.key(), error.entry()), ("secret_header", None));
    assert!(!error.to_string().contains("hunter2"), "{error}");
    let _: &dyn std::error::Error = &error;
}

#[test]
fn forwarding_certificates_needs_a_header_and_somebody_to_trust() {
    assert!(proxies().forwards_certificates());
    let mut settings = trust();
    settings.certificate_header = None;
    assert!(
        !Proxies::new(&settings, &[])
            .unwrap()
            .forwards_certificates()
    );
    let mut settings = trust();
    settings.trusted.clear();
    assert!(
        !Proxies::new(&settings, &[])
            .unwrap()
            .forwards_certificates()
    );
    assert!(
        !Proxies::new(&ProxyTrust::default(), &[])
            .unwrap()
            .forwards_certificates()
    );
}

#[test]
fn a_certificate_is_unverified_unless_the_proxy_is_said_to_verify_it() {
    assert!(!ProxyTrust::default().certificate_verified);
    let one = client("One");
    let value = base64(&one);
    let mut settings = trust();
    settings.subject_header = None;
    settings.certificate_verified = false;
    let passing = Proxies::new(&settings, &[]).unwrap();
    assert!(!leaf_of(certificate(&passing, value.as_bytes())).verified);
    let found = leaf_of(certificate(&proxies(), value.as_bytes()));
    assert!(found.verified);
    assert_eq!(found.chain, [one.der]);
}

#[test]
fn a_subject_no_proxy_verified_is_refused() {
    // The subject comes with no fingerprint to pin: unverified, it is a name anybody can choose.
    let error = refusal(
        |s| s.subject_header = Some("X-Client-Subject".to_owned()),
        &[],
    );
    assert_eq!(
        (error.key(), error.entry()),
        ("subject_header", Some("X-Client-Subject"))
    );
    assert!(error.reason().contains("certificate_verified"), "{error}");
}

#[test]
fn an_address_may_carry_a_port() {
    let list = |text: &str| walk(&[("x-forwarded-for", text.as_bytes())]);
    for written in ["203.0.113.9", "203.0.113.9:4711", "203.0.113.9:0"] {
        assert_eq!(list(written), address(CLIENT), "{written}");
    }
    for written in ["2001:db8::1", "[2001:db8::1]", "[2001:db8::1]:4711"] {
        assert_eq!(list(written), address("2001:db8::1"), "{written}");
    }
    assert_eq!(
        list("203.0.113.9:4711, 192.0.2.3:80, [::ffff:10.0.0.1]:443"),
        address(CLIENT),
        "trusted proxies are found with their ports"
    );
}

#[test]
fn an_entry_that_is_no_address_ends_the_walk_and_is_never_skipped() {
    // An address stands left of each, which a walk that skipped would answer.
    let mut answered = Vec::new();
    for bad in [
        "unknown",
        "_hidden",
        "",
        " ",
        "nonsense",
        "for=198.51.100.7",
    ] {
        for list in [
            format!("203.0.113.9, {bad}"),
            format!("203.0.113.9, {bad}, 10.0.0.1"),
        ] {
            if walk(&[("x-forwarded-for", list.as_bytes())]).is_some() {
                answered.push(list);
            }
        }
    }
    assert_eq!(answered, Vec::<String>::new());
}

fn rfc7239() -> Proxies {
    let mut settings = trust();
    settings.address_header = "Forwarded".to_owned();
    Proxies::new(&settings, &[]).unwrap()
}

fn forwarded(value: &str) -> Caller {
    read(&rfc7239(), &[("forwarded", value.as_bytes())])
}

#[test]
fn forwarded_is_walked_from_the_right_over_each_for() {
    for (value, expected) in [
        ("for=203.0.113.9", CLIENT),
        ("For=203.0.113.9;proto=https;by=10.0.0.1", CLIENT),
        ("FOR=\"203.0.113.9:4711\"", CLIENT),
        ("for=\"203.0.113.9:_port\"", CLIENT),
        ("for=\"[2001:db8::1]\"", "2001:db8::1"),
        ("for=\"[2001:db8::1]:4711\"", "2001:db8::1"),
        ("for=198.51.100.7, for=203.0.113.9", CLIENT),
        ("for=203.0.113.9, for=192.0.2.3, for=10.0.0.1", CLIENT),
        ("for=203.0.113.9,for=\"[::ffff:10.0.0.1]\"", CLIENT),
        (" for=203.0.113.9 ; proto=http ;, for=10.0.0.1 ", CLIENT),
        // Escapes, and separators that are inside quotes and separate nothing.
        ("for=\"203.0.113.\\9\"", CLIENT),
        ("for=203.0.113.9;x=\"a, for=198.51.100.7;b\"", CLIENT),
        (
            "for=203.0.113.9;x=\"\\\", for=198.51.100.7;y=\\\\\"",
            CLIENT,
        ),
        ("x=\"a,b\";for=203.0.113.9, for=10.0.0.1;x=\";,\"", CLIENT),
    ] {
        assert_eq!(forwarded(value).address, address(expected), "{value}");
    }
    let several: [(&str, &[u8]); 3] = [
        ("Forwarded", b"for=198.51.100.7"),
        ("forwarded", b"for=203.0.113.9, for=192.0.2.3"),
        ("FORWARDED", b"for=10.0.0.1"),
    ];
    assert_eq!(
        read(&rfc7239(), &several).address,
        address(CLIENT),
        "several headers are one list, in order"
    );
    for none in ["for=10.0.0.1", "for=192.0.2.3, for=10.0.0.1"] {
        assert_eq!(
            forwarded(none),
            Caller {
                believed: true,
                ..Caller::default()
            }
        );
    }
    let other: [(&str, &[u8]); 1] = [("x-forwarded-for", CLIENT.as_bytes())];
    assert_eq!(read(&rfc7239(), &other).address, None, "another header");
}

#[test]
fn what_stands_left_of_the_answer_changes_nothing() {
    for left in [
        "garbage",
        "for=unknown",
        "for=198.51.100.7;x=\"",
        "\"",
        "for=\"198.51.100.7",
        ";;;=",
    ] {
        let value = format!("{left}, for=203.0.113.9;proto=https");
        let caller = forwarded(&value);
        assert_eq!(caller.address, address(CLIENT), "{value:?}");
        assert_eq!(caller.scheme, Some(Scheme::Https), "{value:?}");
    }
    let bytes: [(&str, &[u8]); 1] = [("forwarded", b"for=\xff\"\x01, for=203.0.113.9")];
    assert_eq!(read(&rfc7239(), &bytes).address, address(CLIENT));
}

#[test]
fn a_forwarded_element_that_is_no_address_ends_the_walk_and_is_never_skipped() {
    // An address stands left of each, which a walk that skipped would answer.
    let mut answered = Vec::new();
    for bad in [
        "for=unknown",
        "for=_hidden",
        "for=\"_hidden:80\"",
        "proto=https",
        "by=10.0.0.1;host=a.example",
        "",
        ";",
        "nonsense",
        "for=",
        "for",
        "=203.0.113.9",
        "for =203.0.113.9",
        "for= 203.0.113.9",
        "for=203.0.113.9 proto=http",
        "for=203.0.113.9:80",
        "for=[2001:db8::1]",
        "for=\"2001:db8::1\"",
        "for=\"198.51.100.7",
        "for=198.51.100.7\"",
        "for=\"198.51.100.7\\\"",
        "for=\"198.51.100.7\";x=\"\u{1}\"",
        "for=198.51.100.7;for=198.51.100.8",
        "for=198.51.100.7;proto=http;Proto=https",
        "for=198.51.100.7;host=a;host=b",
    ] {
        for value in [
            format!("for=203.0.113.9, {bad}"),
            format!("for=203.0.113.9, {bad}, for=10.0.0.1"),
        ] {
            let nothing = Caller {
                believed: true,
                ..Caller::default()
            };
            if forwarded(&value) != nothing {
                answered.push(value);
            }
        }
    }
    assert_eq!(answered, Vec::<String>::new());
    let empty: [(&str, &[u8]); 2] = [("forwarded", b"for=203.0.113.9"), ("forwarded", b"")];
    assert_eq!(read(&rfc7239(), &empty).address, None, "an empty header");
}

#[test]
fn scheme_and_host_come_from_the_element_the_address_came_from() {
    let asked = |value: &str| {
        let caller = forwarded(value);
        (caller.scheme, caller.host)
    };
    let owned = |host: &str| Some(host.to_owned());
    assert_eq!(
        asked("for=203.0.113.9;Proto=HTTPS;Host=\"portal.example:8443\""),
        (Some(Scheme::Https), owned("portal.example:8443"))
    );
    // The outermost believed proxy wrote the element: not the one nearer, nor one further left.
    assert_eq!(
        asked(
            "for=198.51.100.7;proto=https;host=left, for=203.0.113.9;proto=http;host=chosen, for=10.0.0.1;proto=https;host=near"
        ),
        (Some(Scheme::Http), owned("chosen"))
    );
    assert_eq!(
        asked(
            "for=198.51.100.7;proto=https;host=left, for=203.0.113.9, for=10.0.0.1;proto=https;host=near"
        ),
        (None, None),
        "an element that says neither borrows neither"
    );
    assert_eq!(
        asked("for=10.0.0.1;proto=https;host=near"),
        (None, None),
        "no address, no scheme and no host"
    );
    for (written, host) in [
        ("a.example", "a.example"),
        ("a.example.", "a.example."),
        ("my_box", "my_box"),
        ("192.0.2.1:80", "192.0.2.1:80"),
        ("[2001:db8::1]", "[2001:db8::1]"),
        ("[2001:db8::1]:8080", "[2001:db8::1]:8080"),
    ] {
        let value = format!("for=203.0.113.9;host=\"{written}\"");
        assert_eq!(asked(&value).1, owned(host), "{written}");
    }
    for written in [
        "",
        "user@a.example",
        "a.example/path",
        "a.example?q",
        "a.example#f",
        "a b",
        "a\\\\b",
        "a..b",
        ".a",
        "a:",
        "a:port",
        "a:65536",
        "a:1:2",
        "2001:db8::1",
        "[a.example]",
        "[2001:db8::1]x",
        "a.example, b.example",
        "a\tb",
    ] {
        let value = format!("for=203.0.113.9;proto=ftp;host=\"{written}\"");
        let caller = forwarded(&value);
        assert_eq!((caller.scheme, caller.host), (None, None), "{written:?}");
        assert_eq!(caller.address, address(CLIENT), "{written:?}");
    }
}

#[test]
fn scheme_and_host_headers_are_read_only_when_named_and_only_as_one_value() {
    let headers: [(&str, &[u8]); 3] = [
        ("x-forwarded-for", CLIENT.as_bytes()),
        ("X-Forwarded-Proto", b"https"),
        ("X-Forwarded-Host", b" portal.example:8443 "),
    ];
    let unasked = read(&proxies(), &headers);
    assert_eq!((unasked.scheme, unasked.host), (None, None));

    let mut settings = trust();
    settings.scheme_header = Some("X-Forwarded-Proto".to_owned());
    settings.host_header = Some("x-forwarded-host".to_owned());
    let named = Proxies::new(&settings, &[]).unwrap();
    let caller = read(&named, &headers);
    assert_eq!(caller.scheme, Some(Scheme::Https));
    assert_eq!(caller.host.as_deref(), Some("portal.example:8443"));
    let alone = read(&named, &headers[1..]);
    assert_eq!(alone.address, None);
    assert_eq!(
        alone.scheme,
        Some(Scheme::Https),
        "no address list is needed"
    );

    for (scheme, host) in [
        (&b"http, https"[..], &b"a.example, b.example"[..]),
        (b"https,", b"a.example,"),
        (b"spdy", b"a.example/x"),
        (b"", b""),
        (b"\xff", b"\xff"),
    ] {
        let sent: [(&str, &[u8]); 2] = [("x-forwarded-proto", scheme), ("x-forwarded-host", host)];
        let caller = read(&named, &sent);
        assert_eq!((caller.scheme, caller.host), (None, None), "{scheme:?}");
    }
    let twice: [(&str, &[u8]); 4] = [
        ("x-forwarded-proto", b"https"),
        ("x-forwarded-proto", b"https"),
        ("x-forwarded-host", b"a.example"),
        ("x-forwarded-host", b"a.example"),
    ];
    let caller = read(&named, &twice);
    assert_eq!((caller.scheme, caller.host), (None, None), "sent twice");

    let stranger = named.read(PeerTrust::Address(address(CLIENT).unwrap()), &headers);
    assert_eq!((stranger.scheme, stranger.host), (None, None));
    assert_eq!(Scheme::Http.as_str(), "http");
}
