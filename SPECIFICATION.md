# VeilSeed — Product & Technical Specification (`SPECIFICATION.md`)

> **Version:** 1.0.0  
> **Tagline:** Zero-config, local-first PII discovery, foreign-key-safe database subsetting, and deterministic anonymization for SQLite, SQL dumps, CSV, and JSONL — with built-in leak verification and a privacy-preserving MCP server.

---

## 1. Problem Statement
Developers, QA engineers, data analysts, and AI coding workflows constantly need realistic local datasets derived from production data. Commercial platforms (Tonic.ai, Synthesized) cost tens of thousands of dollars annually and require heavy infrastructure, while open-source alternatives (`pg_anon`, `Greenmask`, `pgEdge Anonymizer`) only support PostgreSQL. Teams working with **SQLite**, **SQL dumps**, **CSV/TSV**, and **JSONL** rely on ad-hoc scripts that:
- Break foreign-key relationships when subsetting or pseudonymizing IDs/emails.
- Miss PII hidden inside nested JSON columns (`TEXT` / `JSON` fields) or API tokens/secrets.
- Alter statistical distributions, NULL ratios, or date ordering.
- Offer zero cryptographic proof that raw PII did not survive in the sanitized output.

---

## 2. Core User Workflows & CLI Commands

### 2.1 `veilseed scan <INPUT>` — Dual-Signal PII & Secret Discovery
- **Inputs:** SQLite database (`.db`, `.sqlite`, `.sqlite3`), SQL dump (`.sql`), CSV/TSV (`.csv`, `.tsv`), JSONL/NDJSON (`.jsonl`, `.ndjson`), or a directory of mixed datasets.
- **Detection Signals:**
  - Column/field name semantic heuristics (e.g. `email`, `ssn`, `dob`, `phone`, `iban`, `credit_card`, `api_key`, `address`, `ip_address`).
  - Content validators: RFC email, E.164/regional phone, **Luhn checksum** credit cards, **MOD-97** IBANs, SSN pattern + area validation, **JWT 3-part validation**, **high-entropy secret & key prefix detection** (`sk_live_`, `ghp_`, `AKIA`, `BEGIN RSA PRIVATE KEY`), IPv4/IPv6, coordinates.
  - **Nested JSON path scanning:** Parses JSON objects/arrays embedded inside SQLite/CSV text cells and reports exact JSONPaths (e.g. `events.payload -> $.actor.email`).
- **Outputs:** Rich terminal report, `--format json`, `--format markdown`, `--format sarif` (SARIF 2.1.0 for GitHub Security tab).
- **Flags:** `--sample-rows <N>`, `--min-confidence <0.0..1.0>`, `--fail-on-pii` (CI gate), `--include-values` (off by default to avoid printing raw PII in logs!).

### 2.2 `veilseed init <INPUT>` — Policy Auto-Generation
- Automatically scans `<INPUT>`, discovers the foreign-key dependency graph and PII columns, and generates a clean, documented `veilseed.toml` policy file with recommended masking strategies, subsetting root candidates, and JSONPath rules.

### 2.3 `veilseed run` / `veilseed scrub` / `veilseed subset` — Engine Execution
- **Subsetting (`--root <table> --percent <P>` or `--limit <N>` or `--where <SQL>`):**
  - Builds a directed FK graph across all tables (or configured cross-file join rules for CSV/JSONL).
  - Performs **bidirectional fixed-point closure**:
    - Downstream traversal (children referencing selected parents).
    - Upstream traversal (required parent/lookup rows referenced by selected rows).
    - Handles self-referential and cyclic FKs deterministically.
- **Deterministic Pseudonymization (`--key <SECRET>` / `VEILSEED_KEY`):**
  - HMAC-SHA256 keyed deterministic transformations guarantee identical raw values produce identical synthetic values across every table and file format.
  - **Masking Strategies:**
    - `fake_name`, `fake_first_name`, `fake_last_name`
    - `fake_email` (supports `preserve_domain = true`)
    - `fake_phone` (format-preserving digits keeping punctuation & country prefix)
    - `fake_address`, `fake_city`, `fake_zip`
    - `fake_ssn`, `fake_cc` (Luhn-valid test range), `fake_iban` (MOD-97-valid)
    - `fake_ip` (RFC-5737 / valid synthetic IPv4/IPv6)
    - `date_shift` (deterministic ±N days shift preserving ordering)
    - `numeric_noise` (bounded deterministic jitter keeping mean/range)
    - `mask_partial` (e.g. `a***@e***.com`), `hash_token`, `redact`, `nullify`, `keep`
    - `json_paths` (targeted nested JSON key transformation inside text/JSON columns)
- **Format Conversions:**
  - `SQLite -> SQLite`
  - `SQLite -> SQL dump`
  - `SQL dump -> SQL dump` or `SQL dump -> SQLite`
  - `CSV/TSV -> CSV/TSV`
  - `JSONL -> JSONL`
  - `Directory (mixed CSV/JSONL/SQLite) -> Sanitized Directory`

### 2.4 `veilseed verify <SOURCE> <TARGET>` — Zero-Leak Forensic Audit & Reporting
- **Canary Leak Check:** Extracts sampled raw PII tokens from `<SOURCE>` and scans every cell/row/JSON string in `<TARGET>` to assert **0 surviving raw PII tokens**.
- **Post-Scrub PII Re-Scan:** Flags any unexpected high-confidence PII patterns remaining in `<TARGET>` (excluding expected synthetic formats or configured exceptions).
- **Referential Integrity Check:** Executes `PRAGMA foreign_key_check` on SQLite outputs and verifies 0 dangling foreign keys across all tables/files.
- **Statistical Fidelity Metrics:** Compares row counts, NULL ratios, distinct cardinalities, and numeric distributions.
- **Reports:** Terminal summary, JSON, Markdown, and a **self-contained Interactive HTML Audit Dashboard** (embedded Mermaid/SVG schema & FK graph, table heatmaps, fidelity charts, canary verification badge — 0 external CDNs).

### 2.5 `veilseed diff <SOURCE> <TARGET>`
- Compares schemas, row counts, foreign keys, and side-by-side masked vs. original column samples (with optional redaction).

### 2.6 `veilseed mcp` — Privacy-Preserving Model Context Protocol Server
- Runs over `stdio` JSON-RPC 2.0 (MCP `2024-11-05` / `2025-03-26` compatible).
- Tools exposed to AI agents:
  1. `veilseed_scan`: Inspect schema, FK graph, and PII risk metadata **without leaking raw PII values**.
  2. `veilseed_preview`: Preview safe, on-the-fly anonymized rows from any local SQLite/CSV/JSONL file.
  3. `veilseed_run`: Execute subsetting + anonymization into a safe sandboxed output file.
  4. `veilseed_verify`: Run canary leak & FK integrity verification on a generated dataset.

### 2.7 `veilseed demo` & `veilseed doctor`
- `veilseed demo`: Generates a realistic multi-table e-commerce + SaaS SQLite database (users, organizations, orders, payments, support tickets with nested JSON payloads, and intentional PII traps) in seconds so users can test every workflow immediately.
- `veilseed doctor`: Diagnostics command checking runtime environment, bundled SQLite version, policy validity, key entropy, and filesystem permissions.

---

## 3. Non-Functional Requirements
- **Zero Cost & 100% Offline:** No paid APIs, no telemetry, no cloud calls.
- **Safety First:** Never mutates `<SOURCE>` in-place unless `--in-place --yes-i-am-sure` is explicitly passed; refuses identical source/target paths by default; never prints raw PII to stdout/logs unless `--include-values` is explicitly requested.
- **High Performance:** Streaming readers/writers, batched SQLite transactions, prepared statements, and zero-copy/low-allocation hot paths capable of scrubbing 100,000+ rows in under a second.
- **Single Distributable Binary:** Compiles cleanly on Windows, Linux, and macOS via `cargo build --release` with bundled SQLite.
