//! Whether a person has a factor: every answer, and that the strictest one counts.

use coqui_access::guatiao::library::ProviderError;
use coqui_access::{AccountInfo, AccountPut, Accounts, CredentialInfo, PutOutcome};
use coqui_access_signin::{Enrolment, enrolment, unreadable};

/// A provider listing what it is given, or failing to.
struct Listing(Option<Vec<AccountInfo>>);

impl Accounts for Listing {
    fn accounts(&self) -> Result<Vec<AccountInfo>, ProviderError> {
        self.0
            .clone()
            .ok_or_else(|| ProviderError::internal("the table could not be read"))
    }

    fn put(&self, _: AccountPut) -> Result<PutOutcome, ProviderError> {
        Err(ProviderError::unsupported("a listing"))
    }

    fn remove(&self, _: String) -> Result<(), ProviderError> {
        Err(ProviderError::unsupported("a listing"))
    }
}

fn account(id: &str, name: &str) -> AccountInfo {
    AccountInfo {
        id: id.to_owned(),
        name: name.to_owned(),
        ..AccountInfo::default()
    }
}

fn asked(listed: Vec<AccountInfo>, key: &str) -> Enrolment {
    enrolment(&Listing(Some(listed)), key, &[], |_| true)
}

#[test]
fn an_account_under_a_name_or_an_id_is_enrolled_and_nobody_elses_is() {
    let listed = vec![account("id-ana", "ana"), account("id-ben", "ben")];
    assert_eq!(asked(listed.clone(), "ana"), Enrolment::Enrolled);
    assert_eq!(asked(listed.clone(), "id-ana"), Enrolment::Enrolled);
    assert_eq!(asked(listed.clone(), "eva"), Enrolment::NotEnrolled);
    let listing = Listing(Some(listed));
    assert_eq!(
        enrolment(&listing, "eva", &["x", "id-ben"], |_| true),
        Enrolment::Enrolled
    );
    // An account with no id is not everybody's whose id is not known.
    let nameless = Listing(Some(vec![account("", "ana")]));
    assert_eq!(
        enrolment(&nameless, "eva", &[""], |_| true),
        Enrolment::NotEnrolled
    );
    // And a host that has no key to give has not asked about anybody.
    assert_eq!(
        enrolment(&nameless, "", &["eva"], |_| true),
        Enrolment::CannotTell
    );
}

#[test]
fn a_reset_is_its_own_answer_and_a_disabled_account_still_has_its_factor() {
    let reset = AccountInfo {
        reset: Some(true),
        ..account("id-ana", "ana")
    };
    assert_eq!(asked(vec![reset], "ana"), Enrolment::Reset);
    let disabled = AccountInfo {
        disabled: Some(true),
        ..account("id-ana", "ana")
    };
    assert_eq!(asked(vec![disabled], "ana"), Enrolment::Enrolled);
}

#[test]
fn an_account_with_a_list_of_credentials_needs_one() {
    let with = |credentials| AccountInfo {
        credentials: Some(credentials),
        ..account("id-ana", "ana")
    };
    assert_eq!(asked(vec![with(vec![])], "ana"), Enrolment::NotEnrolled);
    assert_eq!(
        asked(vec![with(vec![CredentialInfo::default()])], "ana"),
        Enrolment::Enrolled
    );
}

#[test]
fn what_cannot_be_read_or_asked_is_never_a_no() {
    let lost = AccountInfo::unreadable_at("ana");
    assert_eq!(asked(vec![lost.clone()], "ana"), Enrolment::CannotTell);
    assert_eq!(
        asked(vec![lost.clone()], "ben"),
        Enrolment::NotEnrolled,
        "another person's lost record is nothing to ben"
    );
    assert_eq!(
        enrolment(&Listing(Some(vec![lost])), "ana", &[], |_| {
            panic!("asked of an account nobody could read")
        }),
        Enrolment::CannotTell
    );
    assert_eq!(
        enrolment(&Listing(None), "ana", &[], |_| true),
        Enrolment::CannotTell
    );
}

#[test]
fn a_name_given_to_a_new_person_is_not_the_old_persons_factor() {
    let old = AccountInfo {
        groups: vec!["uid:1000".to_owned()],
        ..account("id-old", "ana")
    };
    let hers = |uid: &'static str| {
        move |account: &AccountInfo| account.groups.iter().any(|group| group == uid)
    };
    let listing = Listing(Some(vec![old]));
    assert_eq!(
        enrolment(&listing, "ana", &[], hers("uid:1000")),
        Enrolment::Enrolled
    );
    assert_eq!(
        enrolment(&listing, "ana", &[], hers("uid:2000")),
        Enrolment::NotEnrolled
    );
}

#[test]
fn of_several_accounts_the_strictest_answer_counts_in_any_order() {
    let none = AccountInfo {
        credentials: Some(Vec::new()),
        ..account("1", "ana")
    };
    let reset = AccountInfo {
        reset: Some(true),
        ..account("2", "ana")
    };
    let held = account("3", "ana");
    let lost = AccountInfo::unreadable_at("ana");
    let mut listed = Vec::new();
    for (added, answer) in [
        (none, Enrolment::NotEnrolled),
        (reset, Enrolment::Reset),
        (held, Enrolment::Enrolled),
        (lost, Enrolment::CannotTell),
    ] {
        listed.push(added);
        assert_eq!(asked(listed.clone(), "ana"), answer);
        let turned: Vec<_> = listed.iter().rev().cloned().collect();
        assert_eq!(asked(turned, "ana"), answer);
    }
    // A readable account that is somebody else's does not hide the one that cannot be read.
    assert_eq!(
        enrolment(&Listing(Some(listed)), "ana", &[], |_| false),
        Enrolment::CannotTell
    );
}

#[test]
fn an_account_that_cannot_be_read_is_found_by_the_key_it_is_stored_under() {
    // Listed under its key, which stands for its id as well: nothing else of it is known.
    let lost = AccountInfo::unreadable_at("key-of-ana");
    assert_eq!(
        (lost.name.as_str(), lost.id.as_str()),
        ("key-of-ana", "key-of-ana")
    );
    let listing = Listing(Some(vec![lost, account("id-ben", "ben")]));
    assert_eq!(
        enrolment(&listing, "key-of-ana", &["id-ana"], |_| true),
        Enrolment::CannotTell
    );
    // One broken record stops nobody else, and is there for an administrator to see.
    assert_eq!(
        enrolment(&listing, "eva", &[], |_| true),
        Enrolment::NotEnrolled
    );
    assert_eq!(unreadable(&listing).unwrap(), ["key-of-ana"]);
    assert!(unreadable(&Listing(None)).is_err());
}
