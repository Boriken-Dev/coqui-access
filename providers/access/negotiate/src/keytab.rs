//! The service principals of an MIT file keytab, read without Kerberos: the format is a
//! sequence of length-prefixed entries.

/// The principals of the entries whose first component is `HTTP`, as `HTTP/host@REALM`, without
/// repeats, in file order. A file that is not an MIT keytab (version 2, big-endian) is an error.
pub(crate) fn http_principals(bytes: &[u8]) -> Result<Vec<String>, &'static str> {
    if bytes.len() < 2 || bytes[0] != 5 || bytes[1] != 2 {
        return Err("not an MIT keytab (version 0x0502)");
    }
    let mut found: Vec<String> = Vec::new();
    let mut at = 2;
    while at + 4 <= bytes.len() {
        let size = i32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        at += 4;
        // A negative size is a hole left by a deleted entry.
        let length = size.unsigned_abs() as usize;
        if at + length > bytes.len() {
            return Err("a keytab entry runs past the end of the file");
        }
        if size > 0
            && let Some(principal) = principal(&bytes[at..at + length])
            && principal
                .get(..5)
                .is_some_and(|head| head.eq_ignore_ascii_case("HTTP/"))
            && !found.contains(&principal)
        {
            found.push(principal);
        }
        at += length;
    }
    Ok(found)
}

/// The principal an entry starts with: a count of components, the realm, then each component.
fn principal(entry: &[u8]) -> Option<String> {
    let mut at = 0;
    let mut take = |count: usize| {
        let part = entry.get(at..at + count)?;
        at += count;
        Some(part)
    };
    let components = usize::from(u16::from_be_bytes(take(2)?.try_into().ok()?));
    let realm = {
        let length = usize::from(u16::from_be_bytes(take(2)?.try_into().ok()?));
        String::from_utf8_lossy(take(length)?).into_owned()
    };
    let mut names = Vec::new();
    for _ in 0..components {
        let length = usize::from(u16::from_be_bytes(take(2)?.try_into().ok()?));
        names.push(String::from_utf8_lossy(take(length)?).into_owned());
    }
    Some(format!("{}@{realm}", names.join("/")))
}

#[cfg(test)]
mod tests {
    use super::http_principals;

    fn entry(realm: &str, names: &[&str]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(names.len() as u16).to_be_bytes());
        body.extend_from_slice(&(realm.len() as u16).to_be_bytes());
        body.extend_from_slice(realm.as_bytes());
        for name in names {
            body.extend_from_slice(&(name.len() as u16).to_be_bytes());
            body.extend_from_slice(name.as_bytes());
        }
        // name type, timestamp, kvno, key type, key length, key
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.push(3);
        body.extend_from_slice(&18u16.to_be_bytes());
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&[7; 4]);
        let mut framed = (body.len() as i32).to_be_bytes().to_vec();
        framed.extend(body);
        framed
    }

    #[test]
    fn it_lists_http_principals_once_and_skips_holes_and_other_services() {
        let mut file = vec![5, 2];
        file.extend(entry("COQUI.TEST", &["HTTP", "a.coqui.test"]));
        file.extend(entry("COQUI.TEST", &["host", "a.coqui.test"]));
        file.extend((-12i32).to_be_bytes());
        file.extend([0u8; 12]);
        file.extend(entry("COQUI.TEST", &["HTTP", "a.coqui.test"]));
        file.extend(entry("COQUI.TEST", &["HTTP", "b.coqui.test"]));
        assert_eq!(
            http_principals(&file).unwrap(),
            [
                "HTTP/a.coqui.test@COQUI.TEST",
                "HTTP/b.coqui.test@COQUI.TEST"
            ]
        );
    }

    #[test]
    fn it_refuses_what_is_not_a_keytab_or_is_cut_short() {
        assert!(http_principals(b"").is_err());
        assert!(http_principals(&[5, 1]).is_err());
        let mut file = vec![5, 2];
        file.extend(entry("R", &["HTTP", "h"]));
        file.truncate(file.len() - 3);
        assert!(http_principals(&file).is_err());
    }
}
