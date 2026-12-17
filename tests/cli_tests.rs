use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::io::Write;
use std::process::Stdio;
use tempfile::TempDir;

#[test]
fn cli_full_workflow_and_exit_codes() {
    let tmp = TempDir::new().unwrap();
    let prod = tmp.path().join("prod.db");
    let dev = tmp.path().join("dev.db");
    let policy = tmp.path().join("veilseed.toml");
    let sarif = tmp.path().join("scan.sarif");
    let html = tmp.path().join("audit.html");
    let dot = tmp.path().join("schema.dot");

    // 1. demo
    Command::cargo_bin("veilseed")
        .unwrap()
        .args(["demo", "-o"])
        .arg(&prod)
        .args(["--users", "30"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Created realistic multi-table demo DB",
        ));

    // 2. doctor
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("SQLite Engine"));

    // 3. scan --fail-on-pii must exit 2, and write SARIF
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("scan")
        .arg(&prod)
        .args(["--format", "sarif", "--fail-on-pii", "-o"])
        .arg(&sarif)
        .assert()
        .code(2);
    assert!(fs::read_to_string(&sarif).unwrap().contains("2.1.0"));

    // 4. graph (table, mermaid, dot, json)
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("graph")
        .arg(&prod)
        .args(["--format", "dot", "-o"])
        .arg(&dot)
        .assert()
        .success();
    assert!(fs::read_to_string(&dot)
        .unwrap()
        .contains("digraph VeilSeedSchema"));

    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("graph")
        .arg(&prod)
        .args(["--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("topological_order"));

    // 5. init + doctor --config
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("init")
        .arg(&prod)
        .arg("-o")
        .arg(&policy)
        .assert()
        .success();
    Command::cargo_bin("veilseed")
        .unwrap()
        .args(["doctor", "--config"])
        .arg(&policy)
        .assert()
        .success()
        .stdout(predicate::str::contains("VALID"));

    // 6. run with --root, --limit, --seed, --mask, --json
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("run")
        .arg(&prod)
        .arg(&dev)
        .args([
            "--root",
            "users",
            "--limit",
            "6",
            "--seed",
            "99",
            "--key",
            "cli-test-key",
            "--mask",
            "organizations.name=redact",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"foreign_key_violations\": 0"));

    // 7. verify --format html + table + numeric fidelity
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("verify")
        .arg(&prod)
        .arg(&dev)
        .args(["--format", "html", "-o"])
        .arg(&html)
        .assert()
        .success();
    let html_body = fs::read_to_string(&html).unwrap();
    assert!(html_body.contains("ZERO-LEAK VERIFIED"));
    assert!(html_body.contains("Numeric Statistical Fidelity"));

    // 8. diff --samples --json
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("diff")
        .arg(&prod)
        .arg(&dev)
        .args(["--samples", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sample_changes"));

    // 9. --in-place without --yes-i-am-sure must fail
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("run")
        .arg(&dev)
        .arg("--in-place")
        .assert()
        .failure();

    // 10. --in-place WITH --yes-i-am-sure succeeds
    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("run")
        .arg(&dev)
        .args(["--in-place", "--yes-i-am-sure", "--key", "cli-test-key"])
        .assert()
        .success();
}

#[test]
fn cli_verify_detects_tampered_leak_and_exits_2() {
    let tmp = TempDir::new().unwrap();
    let prod = tmp.path().join("p.db");
    let dev = tmp.path().join("d.db");

    Command::cargo_bin("veilseed")
        .unwrap()
        .args(["demo", "-o"])
        .arg(&prod)
        .args(["--users", "10"])
        .assert()
        .success();

    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("run")
        .arg(&prod)
        .arg(&dev)
        .args(["--key", "k1"])
        .assert()
        .success();

    // Inject an intentional raw PII leak from prod into dev
    let raw_email: String = rusqlite::Connection::open(&prod)
        .unwrap()
        .query_row("SELECT email FROM users LIMIT 1", [], |r| r.get(0))
        .unwrap();
    rusqlite::Connection::open(&dev)
        .unwrap()
        .execute("UPDATE users SET email = ?1 WHERE id = 1", [raw_email])
        .unwrap();

    Command::cargo_bin("veilseed")
        .unwrap()
        .arg("verify")
        .arg(&prod)
        .arg(&dev)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("FAIL"));
}

#[test]
fn cli_mcp_stdio_roundtrip() {
    let bin = assert_cmd::cargo::cargo_bin("veilseed");
    let mut child = std::process::Command::new(bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{{}}}}"
        )
        .unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"serverInfo\":{\"name\":\"veilseed\""));
    assert!(stdout.contains("veilseed_preview"));
}
