//! #460: after an agent-host reboot nothing restarted a hand-started
//! connector or its Chromium (#422 part B, #440).
//! `deploy/agent-host/supervise.sh` puts such a host's Chromium and
//! connector under the same systemd units `provision-connector.sh`
//! writes. This checks that the script:
//!
//! - writes systemd units and nothing else, installs no package, and
//!   never reads, copies or writes the tunnel credential (it only tests
//!   the file and reads its owner and mode);
//! - writes the very connector unit `provision-connector.sh` writes;
//! - keeps CDP on loopback and restarts the browser on any exit;
//!
//! and that the docs point at it and at the before-run check. Each
//! check is also run against a bad input, so a checker that accepts
//! everything fails here too. REQ-ARCH-001's own checks of the
//! provisioning scripts are in `req_arch_001_agent_host_docs.rs`.

use std::path::PathBuf;

/// Commands that would write, copy, read or fetch a file around
/// `put_file`.
const FORBIDDEN_COMMANDS: &[&str] = &[
    "tee", "cp", "mv", "ln", "dd", "curl", "wget", "rsync", "scp", "git", "install", "cat",
    "apt-get",
];

fn repo_file(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The script's lines that are not comments, with `\` continuations
/// joined (as in `req_arch_001_agent_host_docs.rs`).
fn code_lines(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for line in script.lines() {
        let t = line.trim();
        if cur.is_empty() && t.starts_with('#') {
            continue;
        }
        if let Some(head) = t.strip_suffix('\\') {
            cur.push_str(head);
            cur.push(' ');
        } else {
            cur.push_str(t);
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The text of the unit a script writes with
/// `put_file /etc/systemd/system/<name> 0644 <<'UNIT'` (or `<<UNIT`).
fn unit_text<'a>(script: &'a str, name: &str) -> &'a str {
    let start = script
        .find(&format!("put_file /etc/systemd/system/{name} 0644 <<"))
        .unwrap_or_else(|| panic!("no put_file for {name}"));
    let body = start + script[start..].find('\n').unwrap() + 1;
    &script[body..body + script[body..].find("\nUNIT\n").unwrap() + 1]
}

fn supervise_script_problems(script: &str, provision_connector: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut in_put_file_def = false;
    for line in code_lines(script) {
        if line.starts_with("put_file()") {
            in_put_file_def = true;
            continue;
        }
        if in_put_file_def {
            if line == "}" {
                in_put_file_def = false;
            }
            continue;
        }
        let words: Vec<&str> = line
            .split(|c: char| c.is_whitespace() || "|;&()".contains(c))
            .filter(|w| !w.is_empty())
            .collect();
        for cmd in FORBIDDEN_COMMANDS {
            if words.first() == Some(cmd) || line.contains(&format!("| {cmd} ")) {
                problems.push(format!("runs {cmd}: {line}"));
            }
        }
        if let Some(pos) = words.iter().position(|w| *w == "put_file") {
            match words.get(pos + 1) {
                Some(path) if path.starts_with("/etc/systemd/system/") && !path.contains("..") => {}
                other => problems.push(format!("writes {other:?}: {line}")),
            }
        }
        // The credential: only the assignment, a -f test and stat.
        // Text inside a die message is not code.
        let code = line.split("die \"").next().unwrap_or("");
        if code.contains("/etc/kharon-connector/token")
            && code != "TOKEN=/etc/kharon-connector/token"
        {
            problems.push(format!("names the credential path: {line}"));
        }
        let uses = code.matches("TOKEN").count();
        let allowed = code.matches("[ -f \"$TOKEN\" ]").count()
            + code.matches("<(stat -c '%U %a' \"$TOKEN\")").count()
            + usize::from(code.starts_with("TOKEN="));
        if uses != allowed {
            problems.push(format!("uses the credential: {line}"));
        }
    }
    let name = "kharon-agent-connector.service";
    if unit_text(script, name) != unit_text(provision_connector, name) {
        problems.push("its connector unit is not provision-connector.sh's".to_owned());
    }
    let browser = unit_text(script, "browser.service");
    for needle in [
        "--remote-debugging-address=127.0.0.1",
        "Restart=always",
        "ProtectHome=yes",
    ] {
        if !browser.contains(needle) {
            problems.push(format!("browser.service lacks {needle}"));
        }
    }
    if !script.contains("*remote-debugging*") {
        problems.push("BROWSER_ARGS may move the debugging address".to_owned());
    }
    problems
}

#[test]
fn req_460_supervise_script_writes_only_units_and_never_touches_the_credential() {
    let script = repo_file("deploy/agent-host/supervise.sh");
    let provision = repo_file("deploy/agent-host/provision-connector.sh");
    let problems = supervise_script_problems(&script, &provision);
    assert!(problems.is_empty(), "{problems:#?}");

    let bad_scripts = [
        format!("{script}\ncat \"$TOKEN\"\n"),
        format!("{script}\nprintf x | install -m 0400 /dev/stdin \"$TOKEN\"\n"),
        format!("{script}\nput_file /etc/kharon-connector/token 0400 </dev/null\n"),
        format!("{script}\nchown root \"$TOKEN\"\n"),
        format!("{script}\napt-get install -y chromium\n"),
        script.replacen("RestartSec=1", "RestartSec=5", 1),
        script.replace(
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-address=0.0.0.0",
        ),
        script.replace("*remote-debugging*|", ""),
    ];
    for (i, bad) in bad_scripts.iter().enumerate() {
        assert_ne!(bad, &script, "bad script {i} did not change the script");
        assert!(
            !supervise_script_problems(bad, &provision).is_empty(),
            "bad script {i} passed the checker"
        );
    }
}

#[test]
fn req_460_path_b_browser_restarts_on_any_exit() {
    // A clean exit (an agent's CDP Browser.close, say) must not leave
    // the host without a browser until someone notices.
    for rel in [
        "deploy/agent-host/provision-connector.sh",
        "deploy/agent-host/supervise.sh",
    ] {
        let unit = unit_text(&repo_file(rel), "browser.service").to_owned();
        assert!(
            unit.contains("Restart=always\nRestartSec=3\n"),
            "{rel}:\n{unit}"
        );
    }
}

#[test]
fn req_460_docs_point_at_supervise_and_the_before_run_check() {
    let runtime = repo_file("docs/agent-runtime-setup.md");
    assert!(runtime.contains("deploy/agent-host/supervise.sh"));
    assert!(runtime.contains("### Keeping it running after a reboot"));
    let checks = repo_file("docs/acceptance-checks.md");
    let before = checks
        .split("### Before each run")
        .nth(1)
        .and_then(|s| s.split("\n### ").next())
        .expect("acceptance-checks.md has a Before each run section");
    for needle in [
        "systemctl is-enabled",
        "systemctl is-active",
        "kharon-agent-connector.service",
        "browser.service",
        "deploy/agent-host/supervise.sh",
        "Without systemd",
        "authenticated",
    ] {
        assert!(before.contains(needle), "before-run rules lack {needle}");
    }
}
