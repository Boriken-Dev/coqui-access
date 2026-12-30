//! What a lookup answers for accounts the system lets in or keeps out, in throwaway containers:
//! Fedora and Debian, each with the service file the README gives for it.
//!
//! Ignored by default. `COQUI_TEST_PAM=podman` (or `docker`; `1` means `podman`) builds the image
//! from `tests/container/`, whose entry point makes the accounts and the PAM services, copies this
//! test's own binary into it and runs it there as root and as plain users. The container and the
//! images are removed afterwards. The accounts' password is made up for the run.
//!
//! `COQUI_TEST_PAM=podman cargo test -p coqui-access-system --test account_check -- --ignored`
//!
//! Each scenario runs on its own and a failure is reported with the others, by name.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use coqui_access::guatiao::{FromValue, Map};
use coqui_access::{Attempt, Authenticator, Directory, Lookup, Verdict};
use coqui_access_system::{SystemAccounts, SystemAccountsConfig};
use guatiao_builder::Described;

/// The questions for the copy of this test inside the container, separated by `;`: each is
/// `<verb> <by> <value>`, then any settings as `key=value`.
const ASK: &str = "COQUI_TEST_PAM_ASK";
const PASSWORD: &str = "COQUI_TEST_PAM_PASSWORD";
const INSIDE: &str = "answers_questions_inside_the_container";

struct Machine {
    runtime: String,
    name: String,
    password: String,
    system: System,
}

#[derive(Clone, Copy, PartialEq)]
enum System {
    Fedora,
    /// Its `common-account` ends in `pam_deny` for everything but success and a password to
    /// change, so what `pam_unix` could not find out arrives as a refusal.
    Debian,
}

impl System {
    fn image(self) -> &'static str {
        match self {
            Self::Fedora => "registry.fedoraproject.org/fedora:44",
            Self::Debian => "docker.io/library/debian:trixie-slim",
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = run(&self.runtime, &["rm", "-f", &self.name]);
        let _ = run(&self.runtime, &["rmi", "-f", &self.image()]);
    }
}

fn run(runtime: &str, args: &[&str]) -> Output {
    Command::new(runtime)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("{runtime}: {error}"))
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

impl Machine {
    fn image(&self) -> String {
        format!("{}-image", self.name)
    }

    fn start(runtime: &str, system: System) -> Self {
        let mut random = [0u8; 12];
        getrandom::fill(&mut random).expect("a random source");
        let machine = Self {
            runtime: runtime.to_owned(),
            name: format!(
                "coqui-system-account-state-{}-{}",
                match system {
                    System::Fedora => "fedora",
                    System::Debian => "debian",
                },
                std::process::id()
            ),
            password: data_encoding::HEXLOWER.encode(&random),
            system,
        };
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/container");
        machine.must(&[
            "build",
            "--build-arg",
            &format!("BASE={}", system.image()),
            "-t",
            &machine.image(),
            here.to_str().unwrap(),
        ]);
        machine.must(&[
            "run",
            "-d",
            "--init",
            "--name",
            &machine.name,
            "-e",
            &format!("ACCOUNT_PW={}", machine.password),
            &machine.image(),
        ]);
        let binary = std::env::current_exe().unwrap();
        let inside = format!("{}:/account_check", machine.name);
        machine.must(&["cp", binary.to_str().unwrap(), &inside]);
        machine.root("chmod 755 /account_check");
        let deadline = Instant::now() + Duration::from_secs(60);
        while !run(runtime, &["exec", &machine.name, "test", "-e", "/ready"])
            .status
            .success()
        {
            let logs = text(&run(runtime, &["logs", &machine.name]));
            assert!(Instant::now() < deadline, "not ready: {logs}");
            std::thread::sleep(Duration::from_millis(200));
        }
        machine
    }

    fn must(&self, args: &[&str]) -> String {
        let output = run(&self.runtime, args);
        assert!(output.status.success(), "{}: {}", args[0], text(&output));
        text(&output)
    }

    /// Runs a shell command in the container as root.
    fn root(&self, command: &str) -> String {
        self.must(&["exec", &self.name, "sh", "-c", command])
    }

    /// The provider's answers in the container to several questions, asked by one process of
    /// `user`.
    fn ask<const N: usize>(&self, user: &str, questions: [&str; N]) -> [String; N] {
        let output = run(
            &self.runtime,
            &[
                "exec",
                "--user",
                user,
                "-e",
                &format!("{ASK}={}", questions.join(";")),
                "-e",
                &format!("{PASSWORD}={}", self.password),
                &self.name,
                "/account_check",
                "--ignored",
                "--exact",
                INSIDE,
                "--nocapture",
            ],
        );
        let said = text(&output);
        let answers: Vec<String> = said
            .lines()
            .filter_map(|line| line.strip_prefix("ANSWER ").map(str::to_owned))
            .collect();
        answers
            .try_into()
            .unwrap_or_else(|_| panic!("not {N} answers in {said}"))
    }
}

/// Runs in the container: builds the provider from each question's settings and prints its answer.
#[test]
#[ignore = "run inside the container by the test below"]
fn answers_questions_inside_the_container() {
    let Ok(questions) = std::env::var(ASK) else {
        return;
    };
    for question in questions.split(';') {
        println!("\nANSWER {}", answer(question).replace('\n', " "));
    }
}

/// How often the service `counted` ran its account part.
fn asked() -> usize {
    std::fs::read_to_string("/run/asked").map_or(0, |lines| lines.lines().count())
}

fn answer(question: &str) -> String {
    let mut words = question.split_whitespace();
    let [verb, by, value] = [(); 3].map(|()| words.next().expect("a verb, a key and a value"));
    let mut settings = Map::new();
    for setting in words {
        let (key, value) = setting.split_once('=').expect("key=value");
        settings.set(key, value);
    }
    Described::<SystemAccountsConfig>::from_value(&settings.into())
        .map_err(|error| format!("settings {error:?}"))
        .and_then(|config| {
            SystemAccounts::try_from(config).map_err(|error| format!("build {error:?}"))
        })
        .map(|accounts| {
            let before = asked();
            let said = said(&accounts, verb, by, value);
            match asked() - before {
                0 => said,
                times => format!("{said}, PAM counted {times}"),
            }
        })
        .unwrap_or_else(|error| error)
}

/// `lookup`; `sign-in` with the right password or `wrong` with another; `both`: the sign-in,
/// then the lookup a host makes with what the sign-in answered; `vanished`: the lookup, the
/// service's file being taken away after the provider was built; `signal`: many lookups and
/// sign-ins at once in a process with a SIGCHLD handler of its own.
fn said(accounts: &SystemAccounts, verb: &str, by: &str, value: &str) -> String {
    let named = Lookup {
        by: by.to_owned(),
        value: value.to_owned(),
        ..Lookup::default()
    };
    let look = |lookup: Lookup| match accounts.lookup(lookup) {
        Ok(Some(person)) => format!("person {}", person.name),
        Ok(None) => "nobody".to_owned(),
        Err(error) => format!("error {error:?}"),
    };
    if verb == "vanished" {
        let file = format!("/etc/pam.d/{}", accounts.config().pam_service);
        std::fs::remove_file(file).expect("the service's file");
    }
    if matches!(verb, "lookup" | "vanished") {
        return look(named);
    }
    let right = std::env::var(PASSWORD).expect("the accounts' password");
    if verb == "signal" {
        return with_a_handler(accounts, &named, &right);
    }
    let verdict = accounts.authenticate(Attempt {
        name: Some(value.to_owned()),
        secret: Some(if verb == "wrong" {
            format!("{right}-not")
        } else {
            right
        }),
        ..Attempt::default()
    });
    let (word, lookup) = match verdict {
        Ok(Verdict::Valid(lookup)) => ("valid".to_owned(), lookup),
        Ok(Verdict::Invalid) => ("invalid".to_owned(), named),
        other => (format!("{other:?}"), named),
    };
    if verb == "both" {
        format!("{word}, {}", look(lookup))
    } else {
        word
    }
}

extern "C" fn on_child(_signal: libc::c_int) {}

/// 400 lookups on 4 threads, and a sign-in after every tenth, in a host that handles SIGCHLD.
fn with_a_handler(accounts: &SystemAccounts, named: &Lookup, password: &str) -> String {
    let handler = on_child as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler does nothing, so it is safe at any moment.
    unsafe { libc::signal(libc::SIGCHLD, handler) };
    let one_thread = || {
        let mut refused = 0;
        for turn in 0..100 {
            if !matches!(accounts.lookup(named.clone()), Ok(Some(_))) {
                refused += 1;
            }
            let attempt = Attempt {
                name: Some(named.value.clone()),
                secret: Some(password.to_owned()),
                ..Attempt::default()
            };
            if turn % 10 == 0 && !matches!(accounts.authenticate(attempt), Ok(Verdict::Valid(_))) {
                refused += 1;
            }
        }
        refused
    };
    let refused: usize = std::thread::scope(|scope| {
        let threads = [(); 4].map(|()| scope.spawn(one_thread));
        threads.map(|thread| thread.join().unwrap()).iter().sum()
    });
    // SAFETY: sets the default, and answers what stood there.
    let stands = unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) } == handler;
    let kept = if stands { "kept" } else { "lost" };
    format!("handler {kept}, {refused} refused")
}

/// The scenarios' failures, told together.
#[derive(Default)]
struct Told(Vec<String>);

impl Told {
    /// Asks all of these in one process of `user`; each answer is the one beside its question.
    fn table<const N: usize>(&mut self, machine: &Machine, user: &str, table: [(&str, &str); N]) {
        let answers = machine.ask(user, table.map(|(question, _)| question));
        for ((question, expected), answer) in table.iter().zip(&answers) {
            self.same(&format!("{user}: {question}"), answer, expected);
        }
    }

    fn same(&mut self, what: &str, answer: &str, expected: &str) {
        println!("{what}: {answer}");
        if answer != expected {
            self.0
                .push(format!("{what}: expected `{expected}`, was `{answer}`"));
        }
    }

    /// The answer starts as `kind` and holds each of `words` and no account's name.
    fn error(&mut self, what: &str, answer: &str, kind: &str, words: &[&str]) {
        println!("{what}: {answer}");
        if !answer.starts_with(kind) || !words.iter().all(|word| answer.contains(word)) {
            self.0.push(format!(
                "{what}: expected `{kind}` with {words:?}, was `{answer}`"
            ));
        }
        for name in ["plain", "neighbour"] {
            if answer.contains(name) {
                self.0
                    .push(format!("{what}: names the account: `{answer}`"));
            }
        }
    }
}

#[test]
#[ignore = "needs a container runtime, named by COQUI_TEST_PAM"]
fn a_lookup_answers_what_fedora_says_of_the_account() {
    every_scenario(System::Fedora);
}

#[test]
#[ignore = "needs a container runtime, named by COQUI_TEST_PAM"]
fn a_lookup_answers_what_debian_says_of_the_account() {
    every_scenario(System::Debian);
}

fn every_scenario(system: System) {
    let Ok(runtime) = std::env::var("COQUI_TEST_PAM") else {
        panic!("COQUI_TEST_PAM names the container runtime: podman or docker");
    };
    let runtime = if runtime == "1" { "podman" } else { &runtime };
    let machine = Machine::start(runtime, system);
    let mut told = Told::default();

    what_each_state_answers(&machine, &mut told);
    a_sign_in_and_its_lookup_agree(&machine, &mut told);
    who_may_ask(&machine, &mut told);
    what_the_service_says(&machine, &mut told);
    a_useless_file_is_told(&machine, &mut told);
    how_often_pam_is_asked(&machine, &mut told);
    told.table(
        &machine,
        "root",
        [("signal name plain", "handler kept, 0 refused")],
    );
    without_the_helper(&machine, &mut told);

    assert!(told.0.is_empty(), "{}", told.0.join("\n"));
}

fn what_each_state_answers(machine: &Machine, told: &mut Told) {
    told.table(
        machine,
        "root",
        [
            ("lookup name plain", "person plain"),
            ("lookup name locked", "person locked"),
            ("lookup name nologin", "person nologin"),
            ("lookup name expired", "nobody"),
            ("lookup name must-change", "nobody"),
            ("lookup name aged", "nobody"),
            ("lookup name aged-out", "nobody"),
            ("lookup name no-such-account", "nobody"),
        ],
    );
    let uids = machine.root("id -u plain; id -u expired");
    let (plain, expired) = uids.trim().split_once('\n').expect("two uids");
    let [plain, expired] = [plain, expired].map(|uid| format!("lookup id {}", uid.trim()));
    told.table(
        machine,
        "root",
        [(&plain, "person plain"), (&expired, "nobody")],
    );
}

/// The right password, then the lookup, by the same process: as root, and as the account itself.
fn a_sign_in_and_its_lookup_agree(machine: &Machine, told: &mut Told) {
    let table = [
        ("both name plain", "valid, person plain"),
        ("both name nologin", "valid, person nologin"),
        ("both name expired", "invalid, nobody"),
        ("both name must-change", "invalid, nobody"),
        ("both name aged", "invalid, nobody"),
        ("both name aged-out", "invalid, nobody"),
    ];
    told.table(machine, "root", table);
    for row in table {
        let account = row.0.rsplit(' ').next().unwrap();
        told.table(machine, account, [row]);
    }
}

fn who_may_ask(machine: &Machine, told: &mut Told) {
    let [another, unchecked, broken_shadow] = machine.ask(
        "plain",
        [
            "lookup name neighbour",
            "lookup name neighbour account_check=off",
            "lookup name expired pam_service=broken-shadow",
        ],
    );
    told.error(
        "a plain user asks about another",
        &another,
        "error",
        &["account_check", "/etc/pam.d/coqui-access"],
    );
    told.same(
        "a plain user asks about another with the check off",
        &unchecked,
        "person neighbour",
    );
    // The option takes what this process may not read for "nothing against the account".
    told.same(
        "a plain user asks about another with broken_shadow",
        &broken_shadow,
        "person expired",
    );
}

fn what_the_service_says(machine: &Machine, told: &mut Told) {
    told.table(
        machine,
        "root",
        [
            ("lookup name plain pam_service=closed-now", "nobody"),
            (
                "lookup name neighbour pam_service=closed-now",
                "person neighbour",
            ),
            ("lookup name plain pam_service=shut", "nobody"),
            ("lookup name plain pam_service=in-usr-lib", "person plain"),
            ("lookup name expired pam_service=no-pass-expiry", "nobody"),
            ("lookup name expired pam_service=broken-shadow", "nobody"),
            // The option holds only where no password was checked, so the two differ.
            (
                "both name must-change pam_service=no-pass-expiry",
                "invalid, person must-change",
            ),
            (
                "both name aged pam_service=no-pass-expiry",
                "invalid, person aged",
            ),
            (
                "lookup name expired pam_service=no-file account_check=off",
                "person expired",
            ),
        ],
    );

    // pam_faillock counts and refuses in its auth part, which a lookup does not run. Its account
    // part clears the count: from Linux-PAM 1.7.2 only after an auth part, before it always.
    let wrong = ("wrong name plain pam_service=counts-failures", "invalid");
    let shut_out = (
        "both name plain pam_service=counts-failures",
        "invalid, person plain",
    );
    told.table(machine, "root", [wrong, wrong, wrong, shut_out]);
    let failures = machine.root("faillock --user plain | grep -c ' V$' || true");
    let left = match machine.system {
        System::Fedora => "3",
        System::Debian => "0",
    };
    told.same("failures after the lookup", failures.trim(), left);

    // With the count cleared in the auth part instead, no version loses it to a lookup.
    let wrong = ("wrong name neighbour pam_service=counts-in-auth", "invalid");
    let shut_out = (
        "both name neighbour pam_service=counts-in-auth",
        "invalid, person neighbour",
    );
    let right = (
        "both name nologin pam_service=counts-in-auth",
        "valid, person nologin",
    );
    told.table(machine, "root", [right, wrong, wrong, wrong, shut_out]);
    let failures = machine.root("faillock --user neighbour | grep -c ' V$' || true");
    told.same("failures counted in the auth part", failures.trim(), "3");

    let [no_module] = machine.ask("root", ["lookup name plain pam_service=no-module"]);
    told.error(
        "a module that is not there",
        &no_module,
        "error",
        &["account_check", "/etc/pam.d/no-module"],
    );
}

fn a_useless_file_is_told(machine: &Machine, told: &mut Told) {
    let services = ["no-file", "only-auth", "bad-control", "bad-type"];
    let questions = services.map(|service| format!("lookup name plain pam_service={service}"));
    let answers = machine.ask("root", questions.each_ref().map(String::as_str));
    for (service, answer) in services.iter().zip(&answers) {
        let file = format!("/etc/pam.d/{service}");
        told.error(service, answer, "build", &["account_check", &file]);
    }
    let [vanished] = machine.ask("root", ["vanished name expired pam_service=vanishing"]);
    told.error(
        "a file taken away after the provider was built",
        &vanished,
        "error",
        &["account_check", "/etc/pam.d/vanishing"],
    );
}

fn how_often_pam_is_asked(machine: &Machine, told: &mut Told) {
    told.table(
        machine,
        "root",
        [
            (
                "lookup name plain pam_service=counted",
                "person plain, PAM counted 1",
            ),
            (
                "lookup name plain pam_service=counted account_check=off",
                "person plain",
            ),
            ("lookup name root pam_service=counted", "nobody"),
            (
                "sign-in name plain pam_service=counted",
                "valid, PAM counted 1",
            ),
            ("wrong name plain pam_service=counted", "invalid"),
        ],
    );
}

fn without_the_helper(machine: &Machine, told: &mut Told) {
    machine.root("rm -f /usr/bin/unix_chkpwd /usr/sbin/unix_chkpwd");
    for (user, question) in [
        ("root", "lookup name plain"),
        ("plain", "lookup name plain"),
        ("plain", "lookup name neighbour"),
    ] {
        let [answer] = machine.ask(user, [question]);
        let what = format!("{user}: {question}, without unix_chkpwd");
        if machine.system == System::Debian && !question.ends_with("neighbour") {
            told.same(&what, &answer, "nobody");
        } else {
            told.error(&what, &answer, "error", &["account_check"]);
        }
    }
}
