//! The account a KDC names in a ticket: `KERB_VALIDATION_INFO` (MS-PAC section 2.5), the logon
//! information buffer of the PAC.
//!
//! The buffer is one NDR type serialization (MS-RPCE section 2.2.6): two headers, a pointer, the
//! structure, then what its pointers name, in order. Every length is held against the bytes that
//! are there before anything is read, nothing is allocated on a length the input gives, and a
//! buffer that departs from the format anywhere is refused whole.

use crate::engine::Account;

/// The type serialization headers: the common one and the private one, eight bytes each.
const HEADERS: usize = 16;
/// The common header of version 1, little-endian.
const COMMON_HEADER: [u8; 4] = [1, 0x10, 8, 0];
/// A security identifier holds at most 15 sub-authorities (MS-DTYP section 2.4.2), one of which
/// is the account's.
const MAX_DOMAIN_SUB_AUTHORITIES: u32 = 14;

/// What is left of a buffer. Alignment counts from its start.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let part = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(part)
    }

    /// `count` elements of `size` bytes.
    fn array(&mut self, count: u32, size: usize) -> Option<&'a [u8]> {
        self.take(usize::try_from(count).ok()?.checked_mul(size)?)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// Skips to a multiple of four, where every structure of this format begins.
    fn align(&mut self) -> Option<()> {
        self.take(self.at.wrapping_neg() % 4).map(|_| ())
    }

    /// A pointer: whether it names anything.
    fn pointer(&mut self) -> Option<bool> {
        self.u32().map(|referent| referent != 0)
    }

    /// The fixed part of an `RPC_UNICODE_STRING`.
    fn string(&mut self) -> Option<Text> {
        let (length, maximum) = (self.u16()?, self.u16()?);
        let present = self.pointer()?;
        let sound =
            length % 2 == 0 && maximum % 2 == 0 && length <= maximum && (present || length == 0);
        sound.then_some(Text {
            units: u32::from(length / 2),
            maximum: u32::from(maximum / 2),
            present,
        })
    }

    /// What the pointer of a string names, a conformant varying array of UTF-16 units; empty for
    /// a pointer that names nothing.
    fn units(&mut self, text: &Text) -> Option<&'a [u8]> {
        if !text.present {
            return Some(&[]);
        }
        self.align()?;
        let (maximum, offset, actual) = (self.u32()?, self.u32()?, self.u32()?);
        if maximum != text.maximum || offset != 0 || actual != text.units {
            return None;
        }
        self.array(actual, 2)
    }

    /// What a pointer to a conformant array of `count` elements of `size` bytes names.
    fn elements(&mut self, present: bool, count: u32, size: usize) -> Option<&'a [u8]> {
        if !present {
            return (count == 0).then_some(&[]);
        }
        self.align()?;
        if self.u32()? != count {
            return None;
        }
        self.array(count, size)
    }

    /// A security identifier: its authority and its sub-authorities, four bytes each.
    fn sid(&mut self) -> Option<(u32, &'a [u8])> {
        self.align()?;
        let count = self.u32()?;
        let head = self.take(8)?;
        if head[0] != 1 || u32::from(head[1]) != count || count > MAX_DOMAIN_SUB_AUTHORITIES + 1 {
            return None;
        }
        // An authority is 48 bits, big-endian, and none above 32 bits is assigned.
        if head[2..4] != [0, 0] {
            return None;
        }
        let authority = u32::from_be_bytes(head[4..8].try_into().ok()?);
        Some((authority, self.array(count, 4)?))
    }
}

/// The fixed part of a string.
struct Text {
    units: u32,
    maximum: u32,
    present: bool,
}

/// A name as text, refused when empty, not UTF-16, or holding what no account or domain name does:
/// a control character, or the `\` that parts the two in a down-level name.
fn name(units: &[u8]) -> Option<String> {
    let units: Vec<u16> = units
        .as_chunks()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .collect();
    let name = String::from_utf16(&units).ok()?;
    let sound = !name.is_empty() && !name.chars().any(|c| c == '\\' || c.is_control());
    sound.then_some(name)
}

/// The account of a logon information buffer (`EffectiveName`, `LogonDomainName`, and
/// `LogonDomainId` followed by `UserId`), or `None` for a buffer that is not one or that does
/// not name an account for certain.
pub(crate) fn account(buffer: &[u8]) -> Option<Account> {
    if buffer.get(..4)? != COMMON_HEADER {
        return None;
    }
    let length = u32::from_le_bytes(buffer.get(8..12)?.try_into().ok()?);
    let end = HEADERS.checked_add(usize::try_from(length).ok()?)?;
    // Whoever placed the buffer may have padded it to eight bytes.
    if buffer.len().checked_sub(end)? >= 8 {
        return None;
    }
    let mut from = Reader {
        bytes: buffer.get(..end)?,
        at: HEADERS,
    };
    if !from.pointer()? {
        return None;
    }

    // The structure: its fields in order, pointers standing for what follows it.
    from.take(6 * 8)?; // LogonTime to PasswordMustChange
    let effective_name = from.string()?;
    let mut others = Vec::with_capacity(5); // FullName to HomeDirectoryDrive
    for _ in 0..5 {
        others.push(from.string()?);
    }
    from.take(4)?; // LogonCount, BadPasswordCount
    let user_id = from.u32()?;
    from.take(4)?; // PrimaryGroupId
    let group_count = from.u32()?;
    let groups = from.pointer()?;
    from.take(4 + 16)?; // UserFlags, UserSessionKey
    let logon_server = from.string()?;
    let logon_domain_name = from.string()?;
    let logon_domain_id = from.pointer()?;
    from.take(8 + 4 + 4 + 8 + 8 + 4 + 4)?; // Reserved1 to Reserved3
    let sid_count = from.u32()?;
    let extra_sids = from.pointer()?;
    let resource_domain = from.pointer()?;
    let resource_count = from.u32()?;
    let resource_groups = from.pointer()?;

    // What the pointers name.
    let effective_name = from.units(&effective_name)?;
    for other in &others {
        from.units(other)?;
    }
    from.elements(groups, group_count, 8)?;
    from.units(&logon_server)?;
    let logon_domain_name = from.units(&logon_domain_name)?;
    if !logon_domain_id {
        return None;
    }
    let (authority, sub_authorities) = from.sid()?;
    let extra = from.elements(extra_sids, sid_count, 8)?;
    for entry in extra.as_chunks::<8>().0 {
        // A pointer and the attributes; each pointer must name an identifier.
        if entry[..4] == [0; 4] {
            return None;
        }
        from.sid()?;
    }
    if resource_domain {
        from.sid()?;
    }
    from.elements(resource_groups, resource_count, 8)?;
    if from.bytes.len() - from.at >= 8 {
        return None;
    }

    // With a `UserId` of zero the account's identifier is the first of `ExtraSids`, a list of
    // groups of other domains: nothing here ties it to the name and the domain.
    let count = sub_authorities.len() / 4;
    if user_id == 0 || count == 0 || count > MAX_DOMAIN_SUB_AUTHORITIES as usize {
        return None;
    }
    let mut sid = format!("S-1-{authority}");
    for part in sub_authorities.as_chunks().0 {
        sid.push_str(&format!("-{}", u32::from_le_bytes(*part)));
    }
    sid.push_str(&format!("-{user_id}"));
    Some(Account {
        name: name(effective_name)?,
        domain: name(logon_domain_name)?,
        sid,
    })
}

#[cfg(test)]
mod tests;
