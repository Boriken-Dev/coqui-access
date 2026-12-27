//! A stored `bind_password` goes back into settings a host showed without it only while the
//! server it is sent to is the same.

use coqui_access::guatiao::schema::read::SchemaRef;
use coqui_access::guatiao::schema::{Schema, UnredactError, redact, unredact};
use coqui_access::guatiao::{Map, Value};
use coqui_access_ldap::LdapAccountsConfig;
use guatiao_builder::Described;

const SHOWN: &str = "***";

/// A change somebody makes to the settings they were shown.
type Change = fn(&mut Map);

fn stored() -> Map {
    let mut value = Map::new();
    value.set("url", "ldaps://directory.example.org");
    value.set("base", "DC=example,DC=org");
    value.set("bind", "CN=search,DC=example,DC=org");
    value.set("bind_password", "stored-password");
    value
}

/// The password `settings` hold, as text.
fn password(settings: &Value) -> Option<&str> {
    let settings: &Map = settings.try_into().expect("an object");
    settings.get("bind_password")?.try_into().ok()
}

/// The stored settings as shown, changed by `change` and handed back.
fn handed_back(change: impl FnOnce(&mut Map)) -> Result<Value, UnredactError> {
    let schema = Described::<LdapAccountsConfig>::schema().expect("a schema");
    let schema = SchemaRef::new(&schema).expect("a schema");
    let stored = Value::from(stored());
    let shown = redact(schema, &stored, SHOWN).expect("shown");
    assert_eq!(password(&shown), Some(SHOWN));
    let mut shown = Map::try_from(shown).expect("an object");
    change(&mut shown);
    unredact(schema, &shown.into(), &stored, SHOWN)
}

#[test]
fn the_password_goes_back_to_the_same_server() {
    let same: [Change; 3] = [
        |_| {},
        |value| value.set("base", "OU=people,DC=example,DC=org"),
        |value| value.set("bind", "CN=other,DC=example,DC=org"),
    ];
    for change in same {
        let back = handed_back(change).expect("the same server");
        assert_eq!(password(&back), Some("stored-password"));
    }
}

#[test]
fn the_password_is_typed_again_for_another_server_or_a_weaker_link() {
    let changed: [(&str, Change); 5] = [
        ("url", |value| {
            value.set("url", "ldaps://elsewhere.example.org")
        }),
        ("url", |value| {
            value.set("url", "ldap://directory.example.org")
        }),
        ("start_tls", |value| value.set("start_tls", true)),
        ("ca_file", |value| value.set("ca_file", "other-ca.pem")),
        ("allow_cleartext_password", |value| {
            value.set("allow_cleartext_password", true);
        }),
    ];
    for (field, change) in changed {
        let Err(UnredactError::Refused(refused)) = handed_back(change) else {
            panic!("{field}: the stored password went back");
        };
        assert_eq!(refused.len(), 1, "{field}");
        assert_eq!(refused[0].key, "bind_password");
        assert_eq!(refused[0].by.as_deref(), Some(field));
    }
}
