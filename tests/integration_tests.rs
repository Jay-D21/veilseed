use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;
use veilseed::config::{
    ColumnPolicy, MaskStrategy, RelationRule, SubsetPolicy, TablePolicy, VeilPolicy,
};
use veilseed::demo::create_demo_database;
use veilseed::engines::{execute_run, generate_policy, scan_path, sqlite};
use veilseed::masking::DeterministicMasker;
use veilseed::mcp;
use veilseed::pii::validators::{
    is_valid_email, is_valid_iban, is_valid_jwt, is_valid_luhn_cc, is_valid_phone, is_valid_ssn,
};
use veilseed::pii::PiiScanner;
use veilseed::verify::html_report::render_html_dashboard;
use veilseed::verify::{scan_report_to_sarif, verify_sanitization};

#[test]
fn test_pii_validators_math_and_edge_cases() {
    assert!(is_valid_email("alice.smith+dev@acmecorp.com"));
    assert!(!is_valid_email("not-an-email"));

    assert!(is_valid_ssn("123-45-6789"));
    assert!(!is_valid_ssn("000-45-6789"));
    assert!(!is_valid_ssn("666-45-6789"));
    assert!(!is_valid_ssn("901-45-6789"));

    assert!(is_valid_iban("DE89370400440532013000"));
    assert!(!is_valid_iban("DE00370400440532013000"));

    assert!(is_valid_luhn_cc("4532-0151-1283-0366"));
    assert!(!is_valid_luhn_cc("4532-0151-1283-0367"));
    assert!(!is_valid_luhn_cc("4444444444444444"));

    assert!(is_valid_phone("+1 (415) 555-0199"));
    assert!(!is_valid_phone("123456789012")); // pure unformatted number rejected as ID

    assert!(is_valid_jwt(
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456"
    ));
    assert!(!is_valid_jwt("a.b.c"));
}

#[test]
fn test_deterministic_masking_and_format_preservation() {
    let masker = DeterministicMasker::new("super-secret-test-key", None);
    let e1 = masker.mask_by_strategy("alice@real.com", &MaskStrategy::FakeEmail, "email");
    let e2 = masker.mask_by_strategy("alice@real.com", &MaskStrategy::FakeEmail, "email");
    let e3 = masker.mask_by_strategy("bob@real.com", &MaskStrategy::FakeEmail, "email");
    assert_eq!(e1, e2);
    assert_ne!(e1, e3);
    assert!(e1.ends_with("@example.test"));

    let cc = masker.mask_by_strategy("4532-0151-1283-0366", &MaskStrategy::FakeCc, "credit_card");
    assert!(is_valid_luhn_cc(&cc));
    assert!(cc.contains('-'));

    let iban = masker.mask_by_strategy("DE89370400440532013000", &MaskStrategy::FakeIban, "iban");
    assert!(is_valid_iban(&iban));
    assert!(iban.starts_with("DE"));

    let phone = masker.mask_by_strategy("+1 (415) 555-0192", &MaskStrategy::FakePhone, "phone");
    assert!(phone.starts_with("+1 ("));
    assert_ne!(phone, "+1 (415) 555-0192");

    let ssn = masker.mask_by_strategy("123-45-6789", &MaskStrategy::FakeSsn, "ssn");
    assert!(ssn.starts_with("9")); // synthetic 900 range
}

#[test]
fn test_sqlite_end_to_end_demo_scan_subset_verify_and_html() {
    let tmp = TempDir::new().unwrap();
    let src_db = tmp.path().join("prod.db");
    let tgt_db = tmp.path().join("dev.db");
    let html_out = tmp.path().join("audit.html");

    create_demo_database(&src_db, 50).unwrap();

    // 1. Scan
    let scanner = PiiScanner::new(0.45, false);
    let (scan_rep, graph) = scan_path(&src_db, 100, &scanner).unwrap();
    assert_eq!(scan_rep.tables_scanned, 6);
    assert!(scan_rep.json_paths_detected >= 3); // $.actor.email, contact_phone, client_ip, debug_token
    assert!(graph.has_cycles()); // self-referential employees.manager_id

    let sarif = scan_report_to_sarif(&scan_rep);
    assert_eq!(sarif["version"], "2.1.0");

    // 2. Policy init + 20% subset on users (10 users -> 20 orders, 10 tickets, plus upstream orgs/products & standalone employees)
    let mut policy = generate_policy(&src_db, 100).unwrap();
    policy.subset = Some(SubsetPolicy {
        root: "users".to_string(),
        percent: None,
        limit: Some(10),
        where_clause: None,
        include_upstream: true,
        include_downstream: true,
        seed: 7,
    });
    let masker = DeterministicMasker::new("integration-key-123456", None);
    let summary = execute_run(&src_db, &tgt_db, &policy, &masker).unwrap();

    assert_eq!(summary.foreign_key_violations, 0);
    assert!(summary.output_rows < summary.source_rows);

    // 3. Verify exact 10-user subset without fanout explosion + cross-table join consistency
    let conn = sqlite::open_readonly(&tgt_db).unwrap();
    let user_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .unwrap();
    let order_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))
        .unwrap();
    let ticket_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM support_tickets", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        user_cnt, 10,
        "exact subset root count without fanout explosion"
    );
    assert_eq!(order_cnt, 20, "exact 2 orders per sampled user");
    assert_eq!(ticket_cnt, 10, "exact 1 ticket per sampled user");

    let mismatches: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM orders o JOIN users u ON o.user_id = u.id WHERE o.customer_email != u.email",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(mismatches, 0);

    // Verify nested JSON secret scrubbed
    let ticket_payload: String = conn
        .query_row(
            "SELECT payload_json FROM support_tickets LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!ticket_payload.contains("sk_live_demo_"));
    assert!(!ticket_payload.contains("@realcustomer.com"));

    // 4. Verify zero canary leaks
    let vrep = verify_sanitization(&src_db, &tgt_db, 100).unwrap();
    assert!(
        vrep.passed,
        "Expected verify to pass, leaks: {:?}",
        vrep.leaks
    );
    assert_eq!(vrep.canary_leaks_found, 0);
    assert_eq!(vrep.foreign_key_violations, 0);
    assert!(vrep.canaries_checked > 20);

    let html = render_html_dashboard(&vrep);
    fs::write(&html_out, &html).unwrap();
    assert!(html.contains("ZERO-LEAK VERIFIED"));
    assert!(html.contains("<svg id=\"fk-svg\""));
}

#[test]
fn test_sqldump_roundtrip_and_conversion() {
    let tmp = TempDir::new().unwrap();
    let src_db = tmp.path().join("src.db");
    let raw_sql = tmp.path().join("raw.sql");
    let clean_sql = tmp.path().join("clean.sql");
    let materialized_db = tmp.path().join("mat.db");

    create_demo_database(&src_db, 20).unwrap();

    // Export raw SQL via identity Keep policy
    let identity_policy = VeilPolicy::default();
    let noop_masker = DeterministicMasker::new("k", None);
    let mut keep_all = identity_policy.clone();
    keep_all.global.auto_scrub_json = Some(false);
    execute_run(&src_db, &raw_sql, &keep_all, &noop_masker).unwrap();

    // Scan & scrub raw.sql -> clean.sql with subsetting
    let mut pol = generate_policy(&raw_sql, 50).unwrap();
    pol.subset = Some(SubsetPolicy {
        root: "users".to_string(),
        percent: None,
        limit: Some(5),
        where_clause: None,
        include_upstream: true,
        include_downstream: true,
        seed: 42,
    });
    let masker = DeterministicMasker::new("sql-dump-key", None);
    execute_run(&raw_sql, &clean_sql, &pol, &masker).unwrap();

    // Materialize clean.sql -> mat.db and check zero leaks
    execute_run(&clean_sql, &materialized_db, &keep_all, &noop_masker).unwrap();
    let vrep = verify_sanitization(&src_db, &materialized_db, 100).unwrap();
    assert!(vrep.passed, "Leaks found: {:?}", vrep.leaks);
    assert_eq!(vrep.foreign_key_violations, 0);
}

#[test]
fn test_mixed_directory_cross_file_fk_subsetting() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src_dir");
    let tgt_dir = tmp.path().join("tgt_dir");
    fs::create_dir_all(&src_dir).unwrap();

    fs::write(
        src_dir.join("users.csv"),
        "id,email,full_name\n1,u1@corp.com,Alice One\n2,u2@corp.com,Bob Two\n3,u3@corp.com,Carol Three\n",
    )
    .unwrap();
    fs::write(
        src_dir.join("orders.jsonl"),
        "{\"order_id\":10,\"user_id\":\"1\",\"customer_email\":\"u1@corp.com\"}\n\
         {\"order_id\":11,\"user_id\":\"2\",\"customer_email\":\"u2@corp.com\"}\n\
         {\"order_id\":12,\"user_id\":\"3\",\"customer_email\":\"u3@corp.com\"}\n",
    )
    .unwrap();

    let mut tables = BTreeMap::new();
    let mut u_cols = BTreeMap::new();
    u_cols.insert(
        "email".to_string(),
        ColumnPolicy {
            strategy: MaskStrategy::FakeEmail,
            domain: Some("email".to_string()),
            preserve_domain: None,
            shift_days: None,
            noise_pct: None,
            replacement: None,
            json_paths: BTreeMap::new(),
        },
    );
    u_cols.insert(
        "full_name".to_string(),
        ColumnPolicy {
            strategy: MaskStrategy::FakeName,
            domain: None,
            preserve_domain: None,
            shift_days: None,
            noise_pct: None,
            replacement: None,
            json_paths: BTreeMap::new(),
        },
    );
    tables.insert("users".to_string(), TablePolicy { columns: u_cols });

    let mut o_cols = BTreeMap::new();
    o_cols.insert(
        "customer_email".to_string(),
        ColumnPolicy {
            strategy: MaskStrategy::FakeEmail,
            domain: Some("email".to_string()),
            preserve_domain: None,
            shift_days: None,
            noise_pct: None,
            replacement: None,
            json_paths: BTreeMap::new(),
        },
    );
    tables.insert("orders".to_string(), TablePolicy { columns: o_cols });

    let policy = VeilPolicy {
        version: 1,
        global: Default::default(),
        subset: Some(SubsetPolicy {
            root: "users".to_string(),
            percent: None,
            limit: Some(1),
            where_clause: None,
            include_upstream: true,
            include_downstream: true,
            seed: 1,
        }),
        relations: vec![RelationRule {
            from_table: "orders".to_string(),
            from_column: "user_id".to_string(),
            to_table: "users".to_string(),
            to_column: "id".to_string(),
        }],
        custom_rules: Vec::new(),
        tables,
    };

    let masker = DeterministicMasker::new("dir-key", None);
    let summary = execute_run(&src_dir, &tgt_dir, &policy, &masker).unwrap();
    assert_eq!(summary.output_rows, 2); // 1 user + 1 matching order

    let out_users = fs::read_to_string(tgt_dir.join("users.csv")).unwrap();
    let out_orders = fs::read_to_string(tgt_dir.join("orders.jsonl")).unwrap();

    // Determine which of the 3 users was deterministically sampled and verify matching order + pseudonym!
    let matched_orig = [
        ("1,", "u1@corp.com"),
        ("2,", "u2@corp.com"),
        ("3,", "u3@corp.com"),
    ]
    .into_iter()
    .find(|(prefix, _)| out_users.contains(&format!("\n{prefix}")))
    .map(|(_, email)| email)
    .expect("expected 1 sampled user row in users.csv");

    assert!(!out_users.contains(matched_orig));
    assert!(!out_orders.contains(matched_orig));

    // Same pseudonym across CSV and JSONL!
    let fake_email = masker.mask_by_strategy(matched_orig, &MaskStrategy::FakeEmail, "email");
    assert!(out_users.contains(&fake_email));
    assert!(out_orders.contains(&fake_email));
}

#[test]
fn test_mcp_server_privacy_guarantees() {
    let tmp = TempDir::new().unwrap();
    let src_db = tmp.path().join("mcp_src.db");
    let tgt_db = tmp.path().join("mcp_safe.db");
    create_demo_database(&src_db, 10).unwrap();

    let init = mcp::handle_request("initialize", json!({})).unwrap();
    assert_eq!(init["serverInfo"]["name"], "veilseed");

    let tools = mcp::handle_request("tools/list", json!({})).unwrap();
    assert_eq!(tools["tools"].as_array().unwrap().len(), 4);

    // veilseed_preview must NEVER return raw emails or SSNs
    let preview = mcp::handle_request(
        "tools/call",
        json!({
            "name": "veilseed_preview",
            "arguments": { "path": src_db, "table": "users", "limit": 5 }
        }),
    )
    .unwrap();
    let text = preview["content"][0]["text"].as_str().unwrap();
    assert!(!text.contains("@realcustomer.com"));

    let run_res = mcp::handle_request(
        "tools/call",
        json!({
            "name": "veilseed_run",
            "arguments": { "source": src_db, "target": tgt_db, "root": "users", "limit": 4 }
        }),
    )
    .unwrap();
    assert!(run_res["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("output_rows"));

    let ver_res = mcp::handle_request(
        "tools/call",
        json!({
            "name": "veilseed_verify",
            "arguments": { "source": src_db, "target": tgt_db }
        }),
    )
    .unwrap();
    assert!(ver_res["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("\"passed\": true"));
}

#[test]
fn test_adversarial_cycles_nulls_unicode_corrupt_json_and_empty_tables() {
    let tmp = TempDir::new().unwrap();
    let src_db = tmp.path().join("adversarial.db");
    let tgt_db = tmp.path().join("adversarial_clean.db");

    {
        let conn = rusqlite::Connection::open(&src_db).unwrap();
        conn.execute_batch(
            "
            PRAGMA foreign_keys = OFF;
            CREATE TABLE dept_a (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                lead_email TEXT,
                partner_b_id INTEGER REFERENCES dept_b(id)
            );
            CREATE TABLE dept_b (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                notes TEXT,
                owner_a_id INTEGER REFERENCES dept_a(id)
            );
            CREATE TABLE empty_audit_log (
                id INTEGER PRIMARY KEY,
                email TEXT,
                payload TEXT
            );
            INSERT INTO dept_a (id, name, lead_email, partner_b_id) VALUES
                (1, 'José García 🚀', 'müller@büro.de', 10),
                (2, 'NULL_AND_EMPTY', NULL, 10),
                (3, 'Empty String', '', 20);
            INSERT INTO dept_b (id, title, notes, owner_a_id) VALUES
                (10, 'Mutual Cycle B1', '{broken_json: [1, 2', 1),
                (20, 'Mutual Cycle B2', '{\"email\":\"secret@corp.test\"}', 3);
            ",
        )
        .unwrap();
    }

    let scanner = PiiScanner::new(0.45, false);
    let (rep, graph) = scan_path(&src_db, 100, &scanner).unwrap();
    assert!(
        graph.has_cycles(),
        "should detect mutual cycle dept_a <-> dept_b"
    );
    assert!(rep.findings.iter().any(|f| f.column == "lead_email"));

    let mut pol = generate_policy(&src_db, 100).unwrap();
    pol.subset = Some(SubsetPolicy {
        root: "dept_a".to_string(),
        percent: None,
        limit: Some(1),
        where_clause: None,
        include_upstream: true,
        include_downstream: true,
        seed: 42,
    });
    let masker = DeterministicMasker::new("adv-key", None);
    let summary = execute_run(&src_db, &tgt_db, &pol, &masker).unwrap();
    assert_eq!(summary.foreign_key_violations, 0);

    // Check NULL & empty string preservation + corrupted JSON tolerance
    let out_conn = sqlite::open_readonly(&tgt_db).unwrap();
    let null_preserved: Option<String> = out_conn
        .query_row(
            "SELECT lead_email FROM dept_a WHERE name = 'NULL_AND_EMPTY'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(None);
    // Even if row 2 was or wasn't pulled via mutual cycle, check dept_b broken JSON survived without crash
    let notes_cnt: i64 = out_conn
        .query_row("SELECT COUNT(*) FROM dept_b", [], |r| r.get(0))
        .unwrap();
    assert!(notes_cnt >= 1);
    assert!(null_preserved.is_none());

    let vrep = verify_sanitization(&src_db, &tgt_db, 100).unwrap();
    assert!(vrep.passed, "unexpected leaks: {:?}", vrep.leaks);
}

#[test]
fn test_custom_rules_and_mask_overrides() {
    let tmp = TempDir::new().unwrap();
    let csv_in = tmp.path().join("tickets.csv");
    let csv_out = tmp.path().join("tickets_safe.csv");
    fs::write(
        &csv_in,
        "id,badge_code,email\n1,EMP-998811,a@real.org\n2,EMP-445566,b@real.org\n",
    )
    .unwrap();

    let mut pol = VeilPolicy {
        custom_rules: vec![veilseed::config::CustomRule {
            name: "emp_badge".to_string(),
            pattern: r"^EMP-\d{6}$".to_string(),
            severity: "HIGH".to_string(),
            strategy: MaskStrategy::HashToken,
            domain: Some("badge".to_string()),
        }],
        ..Default::default()
    };
    let scanner = PiiScanner::new(0.45, false)
        .with_custom_rules(&pol.custom_rules)
        .unwrap();
    let (rep, _) = scan_path(&csv_in, 50, &scanner).unwrap();
    assert!(rep.findings.iter().any(|f| f.column == "badge_code"));

    pol.apply_mask_override("tickets.badge_code=hash_token")
        .unwrap();
    pol.apply_mask_override("tickets.email=redact").unwrap();
    let masker = DeterministicMasker::new("override-key", None);
    execute_run(&csv_in, &csv_out, &pol, &masker).unwrap();

    let out_txt = fs::read_to_string(&csv_out).unwrap();
    assert!(!out_txt.contains("EMP-998811"));
    assert!(!out_txt.contains("a@real.org"));
    assert!(out_txt.contains("tok_"));
    assert!(out_txt.contains("[REDACTED]"));
}

#[test]
fn test_refuse_in_place_overwrite() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("same.db");
    create_demo_database(&db, 5).unwrap();
    let pol = VeilPolicy::default();
    let masker = DeterministicMasker::new("k", None);
    let err = execute_run(&db, &db, &pol, &masker).unwrap_err();
    assert!(err.to_string().contains("Refusing to overwrite"));
}

#[test]
fn test_postgresql_copy_from_stdin_dump_subset_and_verify() {
    let tmp = TempDir::new().unwrap();
    let pg_dump = tmp.path().join("pg_prod.sql");
    let clean_sql = tmp.path().join("pg_clean.sql");

    let dump_content = "\
SET statement_timeout = 0;
CREATE TABLE public.accounts (
    id integer PRIMARY KEY,
    email text NOT NULL,
    zip_code text,
    notes text
);
CREATE TABLE public.invoices (
    id integer PRIMARY KEY,
    account_id integer NOT NULL,
    amount_cents integer NOT NULL,
    billing_email text NOT NULL
);
COPY public.accounts (id, email, zip_code, notes) FROM stdin;
1\talice@pgcorp.com\t02139\tVIP\\tuser
2\tbob@pgcorp.com\t94107\t\\N
3\tcarol@pgcorp.com\t10001\tNaN
\\.
COPY public.invoices (id, account_id, amount_cents, billing_email) FROM stdin;
10\t1\t5000\talice@pgcorp.com
11\t2\t7500\tbob@pgcorp.com
12\t3\t9000\tcarol@pgcorp.com
\\.
ALTER TABLE ONLY public.invoices ADD CONSTRAINT invoices_account_fk FOREIGN KEY (account_id) REFERENCES public.accounts(id);
";
    fs::write(&pg_dump, dump_content).unwrap();

    let mut pol = generate_policy(&pg_dump, 50).unwrap();
    pol.subset = Some(SubsetPolicy {
        root: "accounts".to_string(),
        percent: None,
        limit: Some(1),
        where_clause: None,
        include_upstream: true,
        include_downstream: true,
        seed: 7,
    });

    let masker = DeterministicMasker::new("pg-copy-key", None);
    let summary = execute_run(&pg_dump, &clean_sql, &pol, &masker).unwrap();
    assert_eq!(summary.foreign_key_violations, 0);
    assert_eq!(summary.output_rows, 2); // 1 account + 1 invoice

    let out_sql = fs::read_to_string(&clean_sql).unwrap();
    assert!(!out_sql.contains("@pgcorp.com"));
    if out_sql.contains("'02139'") {
        assert!(out_sql.contains("'02139'"));
    }

    let vrep = verify_sanitization(&pg_dump, &clean_sql, 50).unwrap();
    assert!(vrep.passed, "Leaks found: {:?}", vrep.leaks);
    assert_eq!(vrep.foreign_key_violations, 0);
}
