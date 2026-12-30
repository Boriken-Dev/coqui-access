//! Over a buffer a Samba domain controller wrote for an account of a throwaway domain.

use super::account;
use crate::engine::Account;

/// The logon information of `mallory` in the domain `COQUI`, as hexadecimal.
const MALLORY: &str = "\
01100800ccccccccc801000000000000000002000000000000000000ffffffffffffff7fffffffffffffff7f83909d47\
1b98dd0183500772e498dd018310f73c1cb9dd010e000e00040002000000000008000200000000000c00020000000000\
1000020000000000140002000000000018000200000000004f04000001020000010000001c0002002000000000000000\
00000000000000000000000004000600200002000a000c00240002002800020000000000000000001000000000000000\
000000000000000000000000000000000000000000000000020000002c00020000000000000000000000000007000000\
00000000070000006d0061006c006c006f00720079000000000000000000000000000000000000000000000000000000\
000000000000000000000000000000000000000000000000000000000000000000000000010000000102000007000000\
0300000000000000020000004400430006000000000000000500000043004f0051005500490000000400000001040000\
00000005150000003a67950692c127243b356a8402000000300002000700000034000200070000000100000001010000\
000000120100000005000000010500000000000515000000000000000000000000000000f1010000";

/// Where the structure begins, after the headers and the pointer to it.
const FIXED: usize = 20;
const EFFECTIVE_NAME: usize = FIXED + 48;
const USER_ID: usize = FIXED + 100;
const GROUP_COUNT: usize = FIXED + 108;
const LOGON_DOMAIN_ID: usize = FIXED + 152;
const SID_COUNT: usize = FIXED + 196;
/// What `EffectiveName` points at, the first of what follows the structure.
const NAME_ARRAY: usize = FIXED + 216;

fn mallory() -> Vec<u8> {
    data_encoding::HEXLOWER
        .decode(MALLORY.as_bytes())
        .expect("hexadecimal")
}

fn patched(at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut buffer = mallory();
    buffer[at..at + bytes.len()].copy_from_slice(bytes);
    buffer
}

#[test]
fn a_domain_controllers_buffer_names_the_account_its_domain_and_its_identifier() {
    assert_eq!(
        account(&mallory()),
        Some(Account {
            name: "mallory".to_owned(),
            domain: "COQUI".to_owned(),
            sid: "S-1-5-21-110454586-606585234-2221552955-1103".to_owned(),
        })
    );
}

#[test]
fn every_truncation_is_refused() {
    let whole = mallory();
    for length in 0..whole.len() {
        assert_eq!(account(&whole[..length]), None, "{length} bytes");
        // And with the length in the private header saying what is left.
        if length >= 16 {
            let mut short = whole[..length].to_vec();
            short[8..12].copy_from_slice(&(length as u32 - 16).to_le_bytes());
            assert_eq!(account(&short), None, "{length} bytes, and saying so");
        }
    }
}

#[test]
fn bytes_changed_at_random_give_a_sound_account_or_none() {
    // xorshift64, from a fixed seed: the same changes on every run.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize
    };
    let whole = mallory();
    let (mut taken, mut refused) = (0, 0);
    for _ in 0..50_000 {
        let mut buffer = whole.clone();
        for _ in 0..=random() % 4 {
            let at = random() % buffer.len();
            buffer[at] = random() as u8;
        }
        match account(&buffer) {
            Some(found) => {
                taken += 1;
                for name in [&found.name, &found.domain] {
                    assert!(!name.is_empty() && !name.contains(['\\', '\0']), "{name:?}");
                }
                assert!(found.sid.starts_with("S-1-") && !found.sid.ends_with("-0"));
            }
            None => refused += 1,
        }
    }
    assert!(taken > 0 && refused > 0, "{taken} taken, {refused} refused");
}

#[test]
fn a_count_larger_than_the_buffer_is_refused() {
    for at in [GROUP_COUNT, SID_COUNT, NAME_ARRAY, NAME_ARRAY + 8, 8] {
        for count in [u32::MAX, u32::MAX / 2, 1 << 29, 1 << 16] {
            assert_eq!(account(&patched(at, &count.to_le_bytes())), None, "{at}");
        }
    }
}

#[test]
fn another_format_is_refused() {
    // Version 2, big-endian, a longer header, no structure.
    for (at, byte) in [(0, 2), (1, 0), (2, 16)] {
        assert_eq!(account(&patched(at, &[byte])), None, "{at}");
    }
    assert_eq!(account(&patched(16, &[0; 4])), None);
}

#[test]
fn padding_to_eight_bytes_is_taken_and_more_is_not() {
    let mut buffer = mallory();
    buffer.extend([0; 7]);
    assert!(account(&buffer).is_some());
    buffer.push(0);
    assert_eq!(account(&buffer), None);
}

#[test]
fn an_account_without_a_relative_identifier_is_refused() {
    assert_eq!(account(&patched(USER_ID, &[0; 4])), None);
}

#[test]
fn an_account_without_a_domain_identifier_is_refused() {
    assert_eq!(account(&patched(LOGON_DOMAIN_ID, &[0; 4])), None);
}

/// A writer may count more room than the text takes, in both places that say it.
#[test]
fn a_maximum_above_the_length_is_taken_when_both_say_it() {
    let mut buffer = patched(EFFECTIVE_NAME + 2, &16u16.to_le_bytes());
    assert_eq!(account(&buffer), None);
    buffer[NAME_ARRAY..NAME_ARRAY + 4].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(account(&buffer).unwrap().name, "mallory");
}

#[test]
fn a_name_that_is_absent_or_holds_what_no_account_name_does_is_refused() {
    let text = NAME_ARRAY + 12;
    // A backslash, a NUL, half of a surrogate pair.
    for unit in [u16::from(b'\\'), 0, 0xd800] {
        assert_eq!(account(&patched(text, &unit.to_le_bytes())), None, "{unit}");
    }
    // An odd length, and a length above the maximum.
    for length in [13u16, 16] {
        let buffer = patched(EFFECTIVE_NAME, &length.to_le_bytes());
        assert_eq!(account(&buffer), None, "{length}");
    }
    // No name: a pointer to nothing, with nothing where the array was.
    let mut buffer = patched(EFFECTIVE_NAME, &[0; 8]);
    buffer.drain(NAME_ARRAY..NAME_ARRAY + 12 + 14 + 2);
    let length = buffer.len() as u32 - 16;
    buffer[8..12].copy_from_slice(&length.to_le_bytes());
    assert_eq!(account(&buffer), None);
}
