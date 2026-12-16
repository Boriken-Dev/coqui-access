//! The SSPI acceptor on this machine, with no credential of anyone's: it takes the tokens a
//! client sends before it has proved anything (a malformed one, an NTLM negotiate message).
#![cfg(windows)]

use coqui_access::{Negotiation, NegotiationStep, Negotiator, Verdict};
use coqui_access_negotiate::{ChannelBinding, Negotiate, NegotiateConfig};

/// An NTLM NEGOTIATE message (type 1): the signature, the type, flags, and empty domain and
/// workstation fields. It names nobody.
fn ntlm_negotiate() -> Vec<u8> {
    let mut message = b"NTLMSSP\0".to_vec();
    message.extend_from_slice(&1u32.to_le_bytes());
    message.extend_from_slice(&0xe008_8297u32.to_le_bytes());
    message.extend_from_slice(&[0; 16]);
    message
}

fn provider(ntlm: bool) -> Negotiate {
    let mut config = NegotiateConfig::default();
    config.service_names = vec!["HTTP/sspi.test.invalid".to_owned()];
    config.ntlm = ntlm;
    config.channel_binding = ChannelBinding::Off;
    Negotiate::new(config).expect("the Negotiate package gives inbound credentials")
}

fn token(bytes: Vec<u8>) -> Negotiation {
    Negotiation {
        token: bytes.into(),
        ..Negotiation::default()
    }
}

fn verdict(step: NegotiationStep) -> Verdict {
    match step {
        NegotiationStep::Done(done) => done.verdict,
        other => panic!("expected the end, got {other:?}"),
    }
}

#[test]
fn the_machines_own_name_is_derived_when_none_is_configured() {
    let mut config = NegotiateConfig::default();
    config.channel_binding = ChannelBinding::Off;
    let provider = Negotiate::new(config).expect("a domain or workgroup machine has a DNS name");
    let names = provider.service_names();
    assert_eq!(names.len(), 1);
    assert!(names[0].starts_with("HTTP/") && names[0].len() > "HTTP/".len());
}

#[test]
fn a_token_that_is_not_spnego_is_invalid() {
    let provider = provider(false);
    for bytes in [
        vec![0x60, 0x03, 0x06, 0x01, 0x01],
        vec![0x00; 40],
        vec![0x60],
    ] {
        let step = provider.negotiate(token(bytes)).unwrap();
        assert_eq!(verdict(step), Verdict::Invalid);
    }
}

#[test]
fn a_raw_ntlm_negotiate_is_unknown_until_ntlm_is_on_then_is_challenged() {
    assert_eq!(
        verdict(provider(false).negotiate(token(ntlm_negotiate())).unwrap()),
        Verdict::Unknown
    );
    let provider = provider(true);
    let step = provider.negotiate(token(ntlm_negotiate())).unwrap();
    let NegotiationStep::Continue(challenge) = step else {
        panic!("expected a challenge, got {step:?}");
    };
    assert!(challenge.token.0.starts_with(b"NTLMSSP\0\x02\0\0\0"));
    // An authenticate message that proves nothing is refused, and the exchange is over.
    let mut bogus = b"NTLMSSP\0".to_vec();
    bogus.extend_from_slice(&3u32.to_le_bytes());
    bogus.extend_from_slice(&[0; 60]);
    let next = Negotiation {
        context: Some(challenge.context.clone()),
        ..token(bogus)
    };
    assert_eq!(
        verdict(provider.negotiate(next.clone()).unwrap()),
        Verdict::Invalid
    );
    assert_eq!(verdict(provider.negotiate(next).unwrap()), Verdict::Invalid);
}
