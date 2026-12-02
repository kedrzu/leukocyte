//! The daemon driven in-process, on a temp `LEUKOCYTE_HOME`-style root, against processes the
//! tests spawn themselves. Only a test's own children are ever signalled.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::*;

/// A process the test spawned: `sh` waiting on a `sleep`, with `args` after the script so they
/// show in its argv. Killed and reaped on drop.
struct Spawned(Child);

impl Spawned {
    fn new(args: &[&str], cwd: Option<&Path>) -> Self {
        let mut cmd = Command::new("/bin/sh");
        // `; :` keeps the shell alive instead of exec'ing `sleep`.
        cmd.args(["-c", "sleep 60; :"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(cwd) = cwd {
            cmd.current_dir(cwd);
        }
        Self(crate::test_support::spawn(&mut cmd).unwrap())
    }

    fn pid(&self) -> i32 {
        i32::try_from(self.0.id()).unwrap()
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A marker unique to one test in this test run.
fn marker(test: &str) -> String {
    format!("lk-test-{test}-{}", std::process::id())
}

fn daemon(home: &Path) -> Daemon {
    Daemon::new(
        Paths::under(home),
        Notifier::Record(Vec::new()),
        Watches::none(),
    )
    .unwrap()
}

fn notifications(daemon: &Daemon) -> &[(String, String)] {
    match &daemon.notifier {
        Notifier::Record(sent) => sent,
        _ => panic!("not recording"),
    }
}

fn events(home: &Path) -> Vec<serde_json::Value> {
    fs::read_to_string(Paths::under(home).action_log())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Rules that report every process matching `needle`, as rule `name`.
fn report_rules(name: &str, needle: &str) -> String {
    format!(
        r#"return {{ api = 1, rules = {{
            {{ name = "{name}", match = "{needle}", judge = function(p) return "report", "seen" end }},
        }} }}"#
    )
}

/// The rules that reported on `pid`, in log order.
fn reports_on(home: &Path, pid: i32) -> Vec<String> {
    events(home)
        .iter()
        .filter(|e| e["event"] == "action" && e["kind"] == "report" && e["pid"] == pid)
        .map(|e| e["rule"].as_str().unwrap().to_owned())
        .collect()
}

/// Registers `<config>/rules.lua` in the config, before the daemon starts, and returns its path.
fn register(paths: &Paths) -> PathBuf {
    paths.create_dirs().unwrap();
    let rules = paths.config.join("rules.lua");
    Config {
        mode: ConfigMode::Observe,
        rules: vec![rules.clone()],
    }
    .write(&paths.config_file())
    .unwrap();
    rules
}

/// Writes `text` as a rules file outside the config and returns its path, for a `check`.
fn adhoc(home: &Path, text: &str) -> String {
    let path = home.join("adhoc.lua");
    fs::write(&path, text).unwrap();
    path.display().to_string()
}

fn mode_bits(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_fresh_home_starts_in_observe_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let d = daemon(tmp.path());
    let text = fs::read_to_string(Paths::under(tmp.path()).config_file()).unwrap();
    assert!(text.contains("mode = \"observe\""), "{text}");
    assert_eq!(d.config.mode, ConfigMode::Observe);
    assert_eq!(d.status_reply().mode, ConfigMode::Observe);
    assert!(d.config.rules.is_empty());
}

#[test]
fn a_rules_edit_takes_effect_next_scan_and_a_broken_one_keeps_the_last_valid_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let rules = register(&paths);
    let needle = marker("reload");
    let child = Spawned::new(&[&needle], None);
    let mut d = daemon(tmp.path());

    fs::write(&rules, report_rules("first", &needle)).unwrap();
    d.tick();
    assert_eq!(reports_on(tmp.path(), child.pid()), ["first"]);

    fs::write(&rules, "return { api = 1, rules = { { name = 1 } } }").unwrap();
    d.tick();
    let status = d.status_reply();
    assert!(status.rules[0].loaded);
    assert!(status.rules[0].error.is_some(), "{status:?}");
    assert_eq!(reports_on(tmp.path(), child.pid()), ["first", "first"]);
    let broken = events(tmp.path())
        .iter()
        .filter(|e| e["event"] == "rules_error")
        .count();
    assert_eq!(broken, 1);
    assert_eq!(notifications(&d).len(), 1, "{:?}", notifications(&d));

    // Still broken: neither logged nor notified again.
    d.tick();
    assert_eq!(notifications(&d).len(), 1);

    fs::write(&rules, report_rules("second", &needle)).unwrap();
    d.tick();
    assert_eq!(
        reports_on(tmp.path(), child.pid()),
        ["first", "first", "first", "second"]
    );
    assert!(d.status_reply().rules[0].error.is_none());
}

#[test]
fn every_registered_file_judges_every_process_and_a_missing_or_broken_file_shows_in_status() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let root = tmp.path().canonicalize().unwrap();
    let a = root.join("a/.leukocyte/rules.lua");
    let b = root.join("b/team.lua");
    let missing = root.join("gone/rules.lua");
    let (needle_a, needle_b) = (marker("files-a"), marker("files-b"));
    for (file, name, needle) in [(&a, "a-rule", &needle_a), (&b, "b-rule", &needle_b)] {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, report_rules(name, needle)).unwrap();
    }
    paths.create_dirs().unwrap();
    Config {
        mode: ConfigMode::Observe,
        rules: vec![a.clone(), b.clone(), missing, a.clone()],
    }
    .write(&paths.config_file())
    .unwrap();
    let mut d = daemon(tmp.path());

    // Neither process runs under the directory of either file: every file judges both.
    let child_a = Spawned::new(&[&needle_a], Some(&root));
    let child_b = Spawned::new(&[&needle_b], Some(Path::new("/")));
    d.tick();
    assert_eq!(reports_on(tmp.path(), child_a.pid()), ["a-rule"]);
    assert_eq!(reports_on(tmp.path(), child_b.pid()), ["b-rule"]);

    let status = d.status_reply();
    // A path listed twice is loaded once.
    assert_eq!(status.rules.len(), 3);
    assert!(status.rules[0].loaded && status.rules[1].loaded);
    assert!(!status.rules[2].loaded && status.rules[2].error.is_none());

    fs::write(&a, "return {").unwrap();
    d.tick();
    let status = d.status_reply();
    assert!(status.rules[0].loaded);
    assert!(status.rules[0].error.is_some());
    assert_eq!(reports_on(tmp.path(), child_a.pid()), ["a-rule", "a-rule"]);
}

#[test]
fn the_data_file_reaches_the_rules_and_invalid_json_keeps_the_last_valid_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let rules = register(&paths);
    let data = paths.config.join("rules.json");
    let needle = marker("data");
    let child = Spawned::new(&[&needle], None);
    let named_by_data = format!(
        r#"return {{ api = 1, rules = {{
            {{ name = data.name or "no-data", match = "{needle}",
               judge = function(p) return "report" end }},
        }} }}"#
    );
    fs::write(&rules, named_by_data).unwrap();
    let mut d = daemon(tmp.path());
    d.tick();
    fs::write(&data, r#"{ "name": "from-data" }"#).unwrap();
    d.tick();
    assert!(d.status_reply().rules[0].data);
    fs::write(&data, "{ broken").unwrap();
    d.tick();
    assert_eq!(
        reports_on(tmp.path(), child.pid()),
        ["no-data", "from-data", "from-data"]
    );
    let status = d.status_reply();
    let error = status.rules[0].error.as_deref().unwrap();
    assert!(error.contains("rules.json: invalid JSON"), "{error}");
    let logged = events(tmp.path())
        .into_iter()
        .filter(|e| e["event"] == "rules_error")
        .count();
    assert_eq!(logged, 1);
}

#[test]
fn the_old_repos_key_is_a_loud_config_error() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    paths.create_dirs().unwrap();
    fs::write(
        paths.config_file(),
        "mode = \"observe\"\nrepos = [\"/a\"]\n",
    )
    .unwrap();
    let d = daemon(tmp.path());
    let error = d.status_reply().config_error.unwrap();
    assert!(
        error.contains("leukocyte add <path/to/rules.lua>"),
        "{error}"
    );
    assert_eq!(notifications(&d).len(), 1);
    assert!(
        events(tmp.path())
            .iter()
            .any(|e| e["event"] == "config_error")
    );
}

#[test]
fn a_broken_config_keeps_the_previous_one() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let mut d = daemon(tmp.path());
    assert!(matches!(
        d.handle(Request::Mode {
            mode: ConfigMode::Enforce
        }),
        Response::Mode {
            mode: ConfigMode::Enforce
        }
    ));
    fs::write(paths.config_file(), "mode = \"loud\"").unwrap();
    d.reload();
    assert_eq!(d.config.mode, ConfigMode::Enforce);
    assert!(d.status_reply().config_error.is_some());
    assert_eq!(notifications(&d).len(), 1);
}

const SECRETS: [&str; 4] = [
    "sk-test-0123456789abcdef",
    "hunter2-plain-password",
    "ghp_abcdefghijklmnopqrstuvwxyz0123",
    "s3cr3t-in-url",
];

#[test]
fn argv_secrets_never_reach_the_log_status_or_check_and_the_files_are_private() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let rules = register(&paths);
    let needle = marker("privacy");
    let child = Spawned::new(
        &[
            &needle,
            &format!("--api-key={}", SECRETS[0]),
            "--password",
            SECRETS[1],
            SECRETS[2],
            &format!("https://user:{}@example.com/", SECRETS[3]),
        ],
        None,
    );
    let mut d = daemon(tmp.path());
    fs::write(&rules, report_rules("privacy", &needle)).unwrap();
    d.tick();

    let log = fs::read_to_string(paths.action_log()).unwrap();
    assert_eq!(reports_on(tmp.path(), child.pid()), ["privacy"], "{log}");
    assert!(
        log.contains(&needle),
        "the argv was not logged at all: {log}"
    );
    let Response::Check(check) = d.handle(Request::Check { file: None }) else {
        panic!("check failed");
    };
    let explained = check
        .explanations
        .iter()
        .find(|e| e.pid == child.pid())
        .unwrap();
    assert!(explained.argv.as_ref().unwrap().contains(&needle));
    let Response::Check(adhoc) = d.handle(Request::Check {
        file: Some(adhoc(tmp.path(), &report_rules("adhoc", &needle))),
    }) else {
        panic!("ad-hoc check failed");
    };
    assert!(adhoc.explanations.iter().any(|e| e.pid == child.pid()));
    let replies = [
        serde_json::to_string(&Response::Check(check)).unwrap(),
        serde_json::to_string(&Response::Check(adhoc)).unwrap(),
        serde_json::to_string(&d.handle(Request::Status)).unwrap(),
    ];
    for secret in SECRETS {
        assert!(!log.contains(secret), "{secret} in the action log: {log}");
        for reply in &replies {
            assert!(!reply.contains(secret), "{secret} in a reply: {reply}");
        }
    }

    assert_eq!(mode_bits(&paths.action_log()), 0o600);
    assert_eq!(mode_bits(&paths.data), 0o700);
    assert_eq!(mode_bits(&paths.logs), 0o700);
}

const SLEEPER_ARG: &str = "leukocyte-test-sleeper";

/// Not a test: the body of a long-lived process that is not an Apple binary, so macOS lets the
/// daemon read its environment. Acts only when started with `SLEEPER_ARG`.
#[test]
#[ignore = "helper: runs as a child process of the daemon tests"]
fn sleeper() {
    if std::env::args().any(|arg| arg == SLEEPER_ARG) {
        std::thread::sleep(Duration::from_secs(300));
    }
}

#[test]
fn identity_values_never_reach_the_log_status_or_check() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let needle = marker("identity");
    let rules = register(&paths);
    fs::write(&rules, report_rules("identity", &needle)).unwrap();
    let mut d = daemon(tmp.path());
    let agent_id = format!("sentinel-agent-{}", std::process::id());
    let session_id = format!("sentinel-session-{}", std::process::id());
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "daemon::tests::sleeper", "--ignored", "--quiet"])
        .args([SLEEPER_ARG, &needle])
        .env("PASEO_AGENT_ID", &agent_id)
        .env("CLAUDE_CODE_SESSION_ID", &session_id)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = Spawned(crate::test_support::spawn(&mut cmd).unwrap());

    d.tick();
    d.tick();

    let log = fs::read_to_string(paths.action_log()).unwrap();
    assert_eq!(
        reports_on(tmp.path(), child.pid()),
        ["identity", "identity"],
        "{log}"
    );
    let check = |d: &mut Daemon, file: Option<String>| {
        let Response::Check(check) = d.handle(Request::Check { file }) else {
            panic!("check failed");
        };
        assert!(check.explanations.iter().any(|e| e.pid == child.pid()));
        serde_json::to_string(&Response::Check(check)).unwrap()
    };
    let outputs = [
        ("action log", log),
        ("check", check(&mut d, None)),
        (
            "ad-hoc check",
            check(
                &mut d,
                Some(adhoc(tmp.path(), &report_rules("adhoc", &needle))),
            ),
        ),
        (
            "status",
            serde_json::to_string(&d.handle(Request::Status)).unwrap(),
        ),
        ("notifications", format!("{:?}", notifications(&d))),
    ];
    for value in [&agent_id, &session_id] {
        for (what, text) in &outputs {
            assert!(
                !text.contains(value.as_str()),
                "{value} in the {what}: {text}"
            );
        }
    }
}

#[test]
fn a_failing_rule_is_logged_and_notified_once_until_it_clears() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let rules = register(&paths);
    let needle = marker("evalerr");
    let _child = Spawned::new(&[&needle], None);
    let mut d = daemon(tmp.path());
    let failing = format!(
        r#"return {{ api = 1, rules = {{
            {{ name = "boom", match = "{needle}", judge = function(p) error("broken judge") end }},
        }} }}"#
    );
    fs::write(&rules, failing).unwrap();
    d.tick();
    d.tick();
    let logged = |home: &Path| {
        events(home)
            .iter()
            .filter(|e| e["event"] == "eval_error")
            .count()
    };
    assert_eq!(logged(tmp.path()), 1);
    assert_eq!(notifications(&d).len(), 1);
    assert_eq!(d.status_reply().eval_errors.len(), 1);

    fs::write(&rules, report_rules("boom", &needle)).unwrap();
    d.tick();
    assert!(d.status_reply().eval_errors.is_empty());
}

#[test]
fn keep_protects_a_running_process() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let rules = register(&paths);
    let needle = marker("keep");
    let child = Spawned::new(&[&needle], None);
    let mut d = daemon(tmp.path());
    fs::write(
        &rules,
        format!(
            r#"return {{ api = 1, rules = {{
                {{ name = "k", match = "{needle}", when = "always", quarantine = "1h" }},
            }} }}"#
        ),
    )
    .unwrap();
    d.tick();
    let state = |d: &mut Daemon| {
        let Response::Check(check) = d.handle(Request::Check { file: None }) else {
            panic!("check failed");
        };
        let e = check
            .explanations
            .into_iter()
            .find(|e| e.pid == child.pid())
            .unwrap();
        e.state
    };
    assert_eq!(state(&mut d), "quarantined");
    let Response::Kept { pid, .. } = d.handle(Request::Keep { pid: child.pid() }) else {
        panic!("keep failed");
    };
    assert_eq!(pid, child.pid());
    assert_eq!(state(&mut d), "protected");
}

#[test]
fn check_of_a_file_loads_its_data_and_reports_a_file_that_does_not_load() {
    let tmp = tempfile::tempdir().unwrap();
    let needle = marker("checkdata");
    let child = Spawned::new(&[&needle], None);
    let mut d = daemon(tmp.path());
    d.tick();
    let file = adhoc(
        tmp.path(),
        &format!(
            r#"return {{ api = 1, rules = {{
                {{ name = data.name, match = "{needle}", judge = function(p) return "report" end }},
            }} }}"#
        ),
    );
    fs::write(tmp.path().join("adhoc.json"), r#"{ "name": "checked" }"#).unwrap();
    let Response::Check(reply) = d.handle(Request::Check {
        file: Some(file.clone()),
    }) else {
        panic!("check failed");
    };
    let explained = reply
        .explanations
        .iter()
        .find(|e| e.pid == child.pid())
        .unwrap();
    assert_eq!(explained.rule, "checked");

    fs::write(tmp.path().join("adhoc.json"), "nope").unwrap();
    let reply = d.handle(Request::Check { file: Some(file) });
    assert!(matches!(reply, Response::Error { .. }), "{reply:?}");
}

#[test]
fn an_enforced_kill_is_tracked_in_flight_and_its_report_logged() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let rules = register(&paths);
    let needle = marker("kill");
    let mut child = Spawned::new(&[&needle], None);
    let mut d = daemon(tmp.path());
    fs::write(
        &rules,
        format!(
            r#"return {{ api = 1, rules = {{
                {{ name = "kill-it", match = "{needle}", when = "always", quarantine = "0s",
                   grace = "1s", enforce = true }},
            }} }}"#
        ),
    )
    .unwrap();
    d.handle(Request::Mode {
        mode: ConfigMode::Enforce,
    });
    d.tick();
    let kills: Vec<_> = events(tmp.path())
        .into_iter()
        .filter(|e| e["event"] == "action" && e["kind"] == "kill")
        .collect();
    assert_eq!(kills.len(), 1, "{kills:?}");
    assert_eq!(kills[0]["pid"], child.pid());
    assert!(d.in_flight.contains_key(&ProcKey {
        pid: child.pid(),
        start: kills[0]["start"].as_u64().unwrap(),
    }));
    assert_eq!(d.status_reply().in_flight.len(), 1);

    let deadline = Instant::now() + Duration::from_secs(10);
    while !d.in_flight.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        d.tick();
    }
    assert!(d.in_flight.is_empty());
    let report = events(tmp.path())
        .into_iter()
        .find(|e| e["event"] == "kill_report")
        .unwrap();
    assert_eq!(report["rule"], "kill-it");
    assert!(
        report["report"]["signalled"]
            .as_array()
            .unwrap()
            .contains(&child.pid().into())
    );
    assert!(child.0.wait().is_ok());
}

#[test]
fn without_the_bundle_a_broken_rules_file_still_reaches_the_log_and_status_without_stalling() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    let rules = register(&paths);
    // The system notifier, as the LaunchAgent runs it; the test binary is not in Leukocyte.app.
    let mut d = Daemon::new(
        paths.clone(),
        Notifier::System(platform::notify::Notifier::for_this_process()),
        Watches::none(),
    )
    .unwrap();
    fs::write(&rules, "return { api = 1, rules = { { name = 1 } } }").unwrap();
    let started = Instant::now();
    d.tick();
    assert!(started.elapsed() < Duration::from_secs(5));
    let status = d.status_reply();
    assert!(status.rules[0].error.is_some(), "{status:?}");
    assert_eq!(
        status.notifications,
        Some(NotifyState::Unavailable(
            "not running from Leukocyte.app".to_owned()
        ))
    );
    assert_eq!(
        events(tmp.path())
            .iter()
            .filter(|e| e["event"] == "rules_error")
            .count(),
        1
    );
}
