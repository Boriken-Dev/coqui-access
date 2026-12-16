//! The service name a Kerberos ticket was issued for, read from the plaintext head of the first
//! token.
//!
//! GSSAPI reports the name of the key that opened the ticket, not the name the client asked for:
//! two service names that share one key are one name to it. The ticket carries its own name in the
//! clear (RFC 4120: `Ticket ::= [APPLICATION 1] SEQUENCE { tkt-vno, realm, sname, enc-part }`),
//! inside the AP-REQ the Kerberos mechanism token holds (RFC 4121 section 4.1), inside a SPNEGO
//! token (RFC 4178) for a browser. The name is a label the client sets: it narrows which names of
//! one key are taken, it does not prove anything the key does not.

/// The Kerberos mechanism OIDs followed by the token id of an AP-REQ (`01 00`), as DER.
const KRB5_AP_REQ: [&[u8]; 2] = [
    &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01, 0x00,
    ],
    // Microsoft's OID, 1.2.840.48018.1.2.2.
    &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01, 0x00,
    ],
];

/// One DER element: its tag, its content and what follows it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, &rest[count..])
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

/// The content of the first element of `input` with this tag, looking through the sequence.
fn field(mut input: &[u8], wanted: u8) -> Option<&[u8]> {
    while !input.is_empty() {
        let (tag, content, rest) = element(input)?;
        if tag == wanted {
            return Some(content);
        }
        input = rest;
    }
    None
}

fn text(content: &[u8]) -> Option<String> {
    // GeneralString (0x1b) holding a name.
    let (tag, value, _) = element(content)?;
    (tag == 0x1b).then(|| String::from_utf8_lossy(value).into_owned())
}

/// `HTTP/host@REALM`, from a token that holds a Kerberos AP-REQ, bare or inside SPNEGO; `None`
/// when it holds none or its ticket cannot be read.
pub(crate) fn service_name(token: &[u8]) -> Option<String> {
    let start = KRB5_AP_REQ.iter().find_map(|marker| {
        token
            .windows(marker.len())
            .position(|window| window == *marker)
            .map(|at| at + marker.len())
    })?;
    // AP-REQ ::= [APPLICATION 14] SEQUENCE { pvno, msg-type, ap-options, ticket [3], ... }
    let (tag, request, _) = element(&token[start..])?;
    if tag != 0x6e {
        return None;
    }
    let (_, sequence, _) = element(request)?;
    let ticket = field(sequence, 0xa3)?;
    let (tag, ticket, _) = element(ticket)?;
    if tag != 0x61 {
        return None;
    }
    let (_, ticket, _) = element(ticket)?;
    let realm = text(field(ticket, 0xa1)?)?;
    // PrincipalName ::= SEQUENCE { name-type [0], name-string [1] SEQUENCE OF GeneralString }
    let (_, name, _) = element(field(ticket, 0xa2)?)?;
    let (_, strings, _) = element(field(name, 0xa1)?)?;
    let mut parts = Vec::new();
    let mut rest = strings;
    while !rest.is_empty() {
        let (tag, value, after) = element(rest)?;
        if tag != 0x1b {
            return None;
        }
        parts.push(String::from_utf8_lossy(value).into_owned());
        rest = after;
    }
    (!parts.is_empty()).then(|| format!("{}@{realm}", parts.join("/")))
}

/// Whether a SPNEGO token lists a Kerberos mechanism: `None` for a token that is not SPNEGO.
/// A client that lists none (it has only NTLM, say) has nothing for this provider to accept.
pub(crate) fn offers_kerberos(token: &[u8]) -> Option<bool> {
    const SPNEGO: [u8; 8] = [0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
    let (tag, content, _) = element(token)?;
    if tag != 0x60 || !content.starts_with(&SPNEGO) {
        return None;
    }
    let kerberos = [&KRB5_AP_REQ[0][2..11], &KRB5_AP_REQ[1][2..11]];
    Some(
        kerberos
            .iter()
            .any(|oid| content.windows(oid.len()).any(|window| window == *oid)),
    )
}

#[cfg(test)]
mod tests {
    use super::{KRB5_AP_REQ, service_name};

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]);
        }
        out.extend(content);
        out
    }

    fn ap_req(realm: &str, names: &[&str]) -> Vec<u8> {
        let strings: Vec<u8> = names.iter().flat_map(|n| der(0x1b, n.as_bytes())).collect();
        let name = der(
            0x30,
            &[der(0xa0, &der(0x02, &[2])), der(0xa1, &der(0x30, &strings))].concat(),
        );
        let ticket = der(
            0x61,
            &der(
                0x30,
                &[
                    der(0xa0, &der(0x02, &[5])),
                    der(0xa1, &der(0x1b, realm.as_bytes())),
                    der(0xa2, &name),
                    der(0xa3, &der(0x30, &[0; 8])),
                ]
                .concat(),
            ),
        );
        der(
            0x6e,
            &der(
                0x30,
                &[
                    der(0xa0, &der(0x02, &[5])),
                    der(0xa1, &der(0x02, &[14])),
                    der(0xa2, &[0x03, 0x02, 0x00, 0x00]),
                    der(0xa3, &ticket),
                    der(0xa4, &der(0x30, &[0; 4])),
                ]
                .concat(),
            ),
        )
    }

    #[test]
    fn it_reads_the_name_from_a_bare_token_and_from_one_inside_spnego() {
        let request = ap_req("COQUI.TEST", &["HTTP", "alias.coqui.test"]);
        let bare = [KRB5_AP_REQ[0], &request].concat();
        assert_eq!(
            service_name(&der(0x60, &bare)).as_deref(),
            Some("HTTP/alias.coqui.test@COQUI.TEST")
        );
        let ms = [KRB5_AP_REQ[1], &request].concat();
        let wrapped = der(
            0x60,
            &[
                vec![0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02],
                der(0xa0, &der(0x30, &der(0xa2, &der(0x04, &ms)))),
            ]
            .concat(),
        );
        assert_eq!(
            service_name(&wrapped).as_deref(),
            Some("HTTP/alias.coqui.test@COQUI.TEST")
        );
    }

    #[test]
    fn it_tells_a_spnego_token_that_lists_kerberos_from_one_that_does_not() {
        use super::offers_kerberos;
        let spnego = [0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
        let list = |oid: &[u8]| {
            der(
                0x60,
                &[
                    spnego.to_vec(),
                    der(0xa0, &der(0x30, &der(0xa0, &der(0x30, &der(0x06, oid))))),
                ]
                .concat(),
            )
        };
        let krb5 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
        let ms = [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
        let ntlm = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
        assert_eq!(offers_kerberos(&list(&krb5)), Some(true));
        assert_eq!(offers_kerberos(&list(&ms)), Some(true));
        assert_eq!(offers_kerberos(&list(&ntlm)), Some(false));
        assert_eq!(offers_kerberos(b"NTLMSSP\0"), None);
        assert_eq!(offers_kerberos(&[]), None);
    }

    #[test]
    fn it_says_nothing_of_what_it_cannot_read() {
        assert_eq!(service_name(b""), None);
        assert_eq!(service_name(&[0x60, 0x03, 0x06, 0x01, 0x01]), None);
        let mut request = ap_req("R", &["HTTP", "h"]);
        request.truncate(request.len() - 30);
        let token = der(0x60, &[KRB5_AP_REQ[0], &request].concat());
        assert_eq!(service_name(&token), None);
    }
}
