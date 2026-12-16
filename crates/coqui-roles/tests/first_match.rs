//! The role table decides as a first-match list, whatever evaluates it, and its `mode` key
//! selects another way to combine the matching rules.

use coqui_access::{AuthorizationRequest, Authorizer, Person, Subject};
use coqui_roles::{Mode, Role, RoleAuthorizer, RolePolicy, Rule};

fn person(id: &str, name: &str, groups: &[&str]) -> Person {
    Person {
        id: id.to_owned(),
        name: name.to_owned(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        ..Person::default()
    }
}

fn ask(
    policy: &RoleAuthorizer,
    person: &Person,
    action: &str,
    resource: &str,
    ancestors: &[&str],
) -> bool {
    policy
        .authorize(AuthorizationRequest {
            person: person.clone(),
            action: action.to_owned(),
            resource: resource.to_owned(),
            ancestors: ancestors.iter().map(|scope| (*scope).to_owned()).collect(),
        })
        .unwrap()
        .allowed
}

/// The rule list read directly: the first rule whose subject and scope match decides.
fn reference(policy: &RolePolicy, request: &AuthorizationRequest) -> bool {
    policy
        .rules
        .iter()
        .find(|rule| {
            let subject: Subject = rule.subject.parse().unwrap();
            subject.matches(&request.person)
                && (rule.scope == "*"
                    || rule.scope == request.resource
                    || (rule.propagate && request.ancestors.contains(&rule.scope)))
        })
        .is_some_and(|rule| {
            policy
                .roles
                .iter()
                .find(|role| role.name == rule.role)
                .is_some_and(|role| role.actions.contains(&request.action))
        })
}

struct Lcg(u64);

impl Lcg {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % bound
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

#[test]
fn the_compiled_table_decides_as_the_rule_list_read_directly() {
    let subjects = [
        "account:a",
        "account:b",
        "group:g1",
        "group:G2",
        "person:p1",
        "any:signed-in",
    ];
    let scopes = ["*", "site:x", "site:y", "site:z"];
    let roles = [
        ("r1", vec!["read"]),
        ("r2", vec!["write"]),
        ("r3", vec!["read", "write"]),
        ("r4", vec!["other"]),
    ];
    let people = [
        person("p1", "a", &["g1"]),
        person("p2", "b", &["g2"]),
        person("p3", "c", &["g1", "g2"]),
        person("", "a", &["g1"]),
        Person::default(),
    ];
    let resources = ["site:x", "site:y", "site:z", "site:w"];
    let actions = ["read", "write", "other", "unknown"];
    let mut random = Lcg(7);
    let mut decided = [0usize; 2];
    for _ in 0..400 {
        let mut policy = RolePolicy::new();
        policy.roles = roles
            .iter()
            .map(|(name, actions)| Role::new(*name, actions.iter().copied()))
            .collect();
        for _ in 0..random.below(7) {
            let rule = Rule::new(
                random.pick(&subjects),
                random.pick(&scopes),
                random.pick(&["r1", "r2", "r3", "r4"]),
            )
            .propagate(random.below(2) == 0);
            policy.rules.push(rule);
        }
        let authorizer = RoleAuthorizer::new(policy.clone()).unwrap();
        for who in &people {
            for resource in resources {
                let ancestors: Vec<String> = scopes[1..]
                    .iter()
                    .filter(|_| random.below(2) == 0)
                    .map(|scope| (*scope).to_owned())
                    .collect();
                for action in actions {
                    let request = AuthorizationRequest {
                        person: who.clone(),
                        action: action.to_owned(),
                        resource: resource.to_owned(),
                        ancestors: ancestors.clone(),
                    };
                    let expected = reference(&policy, &request);
                    decided[usize::from(expected)] += 1;
                    assert_eq!(
                        authorizer.authorize(request.clone()).unwrap().allowed,
                        expected,
                        "{policy:?} {request:?}"
                    );
                }
            }
        }
    }
    assert!(decided.iter().all(|&count| count > 500), "{decided:?}");
}

#[test]
fn first_match_is_the_default_and_the_mode_key_selects_another() {
    assert_eq!(RolePolicy::new().mode, Mode::FirstMatch);
    let table = |mode: Option<Mode>| {
        let mut builder = RoleAuthorizer::builder()
            .role("none", ["x.nothing"])
            .role("reader", ["x.read"])
            .rule(Rule::new("group:g", "*", "none"))
            .rule(Rule::new("group:g", "*", "reader"));
        if let Some(mode) = mode {
            builder = builder.mode(mode);
        }
        builder.build().unwrap()
    };
    let member = person("i", "n", &["g"]);
    assert!(!ask(&table(None), &member, "x.read", "r", &[]));
    assert!(!ask(
        &table(Some(Mode::FirstMatch)),
        &member,
        "x.read",
        "r",
        &[]
    ));
    // Another mode combines the matching rules instead: the roles are unioned.
    for mode in [Mode::DenyOverrides, Mode::Additive, Mode::Ordered] {
        assert!(
            ask(&table(Some(mode)), &member, "x.read", "r", &[]),
            "{mode:?}"
        );
    }
}

#[test]
fn the_mode_is_read_from_configuration_and_defaults_to_first_match() {
    let read = |keys: &[(&str, &str)]| {
        let mut partial = coqui_builder::Partial::<RolePolicy>::new();
        for (key, text) in keys {
            partial.set(key, text).unwrap();
        }
        partial.build().unwrap()
    };
    assert_eq!(read(&[]).mode, Mode::FirstMatch);
    assert_eq!(
        read(&[("mode", "deny_overrides")]).mode,
        Mode::DenyOverrides
    );
    assert_eq!(read(&[("mode", "first_match")]).mode, Mode::FirstMatch);
    let mut partial = coqui_builder::Partial::<RolePolicy>::new();
    assert!(partial.set("mode", "no_such_mode").is_err() || partial.build().is_err());
}

#[test]
fn a_role_and_an_action_of_one_name_are_two_things() {
    let policy = RoleAuthorizer::builder()
        .role("admin", ["admin", "role:admin", "action:admin"])
        .role("viewer", ["viewer"])
        .rule(Rule::new("account:a", "*", "admin"))
        .build()
        .unwrap();
    let a = person("i", "a", &[]);
    for action in ["admin", "role:admin", "action:admin"] {
        assert!(ask(&policy, &a, action, "x", &[]), "{action}");
    }
    assert!(!ask(&policy, &a, "viewer", "x", &[]));
    assert!(!ask(&policy, &a, "", "x", &[]));
}
