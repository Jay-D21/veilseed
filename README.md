<div align="center">

# VeilSeed

**Zero-config, local-first PII discovery, foreign-key-safe database subsetting, and deterministic anonymization for SQLite, SQL dumps, CSV/TSV, and JSONL — with Aho-Corasick canary leak verification and a privacy-preserving MCP server.**

[![CI](https://github.com/Jay-D21/veilseed/actions/workflows/ci.yml/badge.svg)](https://github.com/Jay-D21/veilseed/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/Version-v1.0.0-brightgreen.svg)](https://github.com/Jay-D21/veilseed/releases/tag/v1.0.0)
[![Cost](https://img.shields.io/badge/Cost-%240%20Local--First-success.svg)](#why-we-built-this)
[![SQLite](https://img.shields.io/badge/SQLite-3.46.0%20Bundled-003B57.svg)](Cargo.toml)

</div>

---

## Why We Built This

Every engineering team needs realistic local datasets for development, QA reproduction, analytics exports, and AI coding workflows. Yet today you face a broken choice:

1. **Enterprise SaaS Platforms (Tonic.ai, Synthesized):** Cost $20,000–$100,000+/year and demand heavy cloud infrastructure.
2. **PostgreSQL-Only OSS Tools (`pg_anon`, `Greenmask`, `pgEdge Anonymizer`):** Great for live Postgres servers, but leave **SQLite**, **`.sql` dumps (MySQL, SQLite, PostgreSQL `COPY`)**, **CSV/TSV**, **JSONL**, and **mixed file directories** unsupported.
3. **Ad-Hoc Python/Bash Scripts:** Break foreign-key integrity during subsetting, generate inconsistent pseudonyms across tables, miss PII buried inside nested JSON columns (`payload_json`), skew numeric/NULL distributions, and provide **zero proof** that raw customer data didn't leak.

**VeilSeed** solves all of this in a **single ~5.7 MB native Rust binary** — $0, 100% offline, zero Docker, zero Python runtime, and bundled SQLite `3.46.0`.

---

## Key Capabilities

- **Dual-Signal PII & Secret Discovery (`veilseed scan`):** Combines normalized column-name heuristics (snake/camel/kebab-case) with mathematical content validators:
  - RFC-5322 Email, E.164/regional Phone (excluding ISO dates/UUIDs), **Luhn** credit cards, **ISO-7064 MOD-97** IBANs, US SSNs, IPv4/IPv6, Geo coordinates, and **base64url-decoded JWT headers** (`alg`/`typ`).
  - **Secret & Token Hunter:** Prefix signatures (`sk_live_`, `ghp_`, `AKIA`, `xoxb-`, `AIza`, PEM private keys), embedded URI credentials, and Shannon entropy scoring.
  - **Nested JSONPath Scanner:** Automatically parses JSON objects/arrays inside `TEXT`/`JSON` columns or CSV cells and flags exact paths (`$.actor.email`, `$.debug_token`).
  - **Custom Regex Rules:** Define organization-specific patterns (`[[custom_rules]]` in `veilseed.toml`, e.g., `^EMP-\d{6}$`) with custom severity and masking strategies.
  - **CI/CD Security Gates:** Export **SARIF 2.1.0**, JSON, Markdown, or terminal tables with `--fail-on-pii`.
- **Two-Phase FK-Safe Subsetting (`veilseed run --root ...`):**
  - Traverses both **downstream children** and **upstream lookup parents** via fixed-point frontier closure without fanout explosion.
  - Handles **self-referential FKs** (`employees.manager_id -> employees.id`) and **multi-table cycles** (`A <-> B`) deterministically using Kahn's topological ordering.
  - Supports cross-file joins (`[relations]`) across **mixed directories of CSV, TSV, and JSONL**!
- **Cryptographically Deterministic Pseudonymization:**
  - Uses keyed **HMAC-SHA256** (`domain\0input`) with an FNV-1a memoization cache (`MaskMemo`) and automatic `UNIQUE` constraint collision resolution.
  - `alice@realcorp.com` maps to the exact same synthetic email across `app.db`, `dump.sql`, `users.csv`, and `orders.jsonl`—keeping every join valid.
  - **19 Masking Strategies:** `fake_name`, `fake_first_name`, `fake_last_name`, `fake_email`, `fake_phone`, `fake_address`, `fake_city`, `fake_zip`, `fake_ssn`, `fake_cc` (Luhn-valid), `fake_iban` (MOD-97-valid), `fake_ip` (RFC 6598/5737 safe ranges), `date_shift`, `numeric_noise`, `mask_partial`, `hash_token`, `redact`, `nullify`, `keep`, plus nested `json_paths`.
- **Forensic Zero-Leak Verification & HTML Dashboard (`veilseed verify`):**
  - Builds an **Aho-Corasick multi-pattern automaton** from up to thousands of sampled source PII canaries and scans every cell, SQL literal, and nested JSON scalar in the output.
  - Audits `PRAGMA foreign_key_check` (SQLite) and cross-table/cross-file FK constraints (`0` violations), NULL-ratio drift, and **Numeric Mean Drift %**.
  - Generates a **self-contained Interactive HTML Audit Dashboard** (0 external CDNs) with an interactive SVG Foreign-Key Graph, verification badge, and fidelity tables.
- **Privacy-Preserving MCP Server (`veilseed mcp`):**
  - Exposes `veilseed_scan`, `veilseed_preview`, `veilseed_run`, and `veilseed_verify` over `stdio` JSON-RPC 2.0 so AI coding assistants inspect schemas and realistic anonymized previews without ever seeing raw customer PII.

---

## Architecture

```mermaid
flowchart LR
    subgraph Inputs["Source Adapters"]
        SQ[("SQLite (.db/.sqlite)")]
        SQLD["SQL Dump (.sql / pg COPY)"]
        CSV["CSV / TSV"]
        JSONL["JSONL / NDJSON"]
        DIR["Mixed Directory"]
    end

    subgraph Core["VeilSeed Engine (Single Rust Binary)"]
        SCAN["Dual-Signal PII & Secret Scanner\n(Heuristics + Luhn/MOD97/JWT/Entropy + JSONPath + Custom Regex)"]
        GRAPH["Relational & Cross-File Graph\n(Two-Phase FK Closure + Cycle Handling)"]
        MASK["Deterministic HMAC-SHA256 Masker\n(FNV-1a MaskMemo + Format-Preserving + Date Shift + Noise)"]
        VERIFY["Forensic Verifier\n(Aho-Corasick Canary Scan + FK Check + Numeric/Null Fidelity)"]
    end

    subgraph Outputs["Targets & Interfaces"]
        OUT_DB[("Sanitized SQLite / SQL / CSV / JSONL")]
        REP["Terminal / JSON / Markdown / SARIF 2.1.0 / HTML Dashboard"]
        MCP["MCP stdio Server (AI Privacy Gateway)"]
    end

    Inputs --> SCAN --> GRAPH --> MASK --> OUT_DB
    OUT_DB --> VERIFY --> REP
    Core <--> MCP
```

---

## 1-Minute Quickstart

### Installation

**Option A — Download Prebuilt Release Binary:**
Download the latest binary from [GitHub Releases](https://github.com/Jay-D21/veilseed/releases/tag/v1.0.0) and place `veilseed` on your `PATH`.

**Option B — Build from Source (Rust 1.75+):**
```bash
git clone https://github.com/Jay-D21/veilseed.git
cd veilseed
cargo install --path .
```

### 10-Second Playground (Zero Setup)

Test every capability immediately using VeilSeed's built-in realistic e-commerce + SaaS database generator (complete with self-referential `employees`, Luhn credit cards, and nested JSON `sk_live_demo_*` secret traps):

```bash
# 1. Generate a realistic 1,000-user multi-table SQLite database
veilseed demo -o prod.db --users 1000

# 2. Scan for PII, secrets, nested JSONPaths, and FK topology
veilseed scan prod.db

# 3. Auto-generate a documented veilseed.toml anonymization policy
veilseed init prod.db -o veilseed.toml

# 4. Create a 10% FK-safe subset + deterministically scrub all PII & JSON secrets
veilseed run prod.db dev.db --root users --percent 10 --key "my-team-dev-secret-2026"

# 5. Prove 0 raw canary leaks, 0 FK violations, and emit an interactive HTML audit dashboard
veilseed verify prod.db dev.db --format html -o audit.html
```

---

## CLI & Format Guide

### Supported Format Conversions

| Source Input | Supported Output Targets |
|---|---|
| **SQLite** (`.db`, `.sqlite`, `.sqlite3`) | SQLite (`.db`) · SQL Dump (`.sql`) |
| **SQL Dump** (`.sql` — SQLite, MySQL, PostgreSQL `COPY ... FROM stdin`) | SQL Dump (`.sql`) · SQLite (`.db`) |
| **CSV / TSV** (`.csv`, `.tsv`) | CSV / TSV |
| **JSONL / NDJSON** (`.jsonl`, `.ndjson`) | JSONL / NDJSON |
| **Mixed Directory** (CSV + TSV + JSONL + SQLite) | Sanitized Directory (with cross-file FK closure) |

### Command Reference

```bash
# Scan with custom regex rules and SARIF 2.1.0 CI gate (exits 2 if PII found)
veilseed scan prod.db --config veilseed.toml --format sarif -o scan.sarif --fail-on-pii

# Inspect foreign-key topology, cycles, and topological insert order
veilseed graph prod.db --format mermaid
veilseed graph prod.db --format dot -o schema.dot

# Ad-hoc CLI masking overrides without editing TOML
veilseed run prod.db dev.db --root users --limit 250 --seed 99 \
  --mask organizations.name=redact --mask orders.total_cents=numeric_noise

# Strict verification gate (fails on canary leaks, FK violations, residual MEDIUM/HIGH PII, or >25% NULL drift)
veilseed verify prod.db dev.db --strict

# Compare schemas, row counts, and redacted before/after samples
veilseed diff prod.db dev.db --samples

# Destructive in-place scrubbing (requires explicit double safety flag)
veilseed run staging.db --in-place --yes-i-am-sure --key "$VEILSEED_KEY"

# Environment, bundled SQLite, key strength, and policy diagnostics
veilseed doctor --config veilseed.toml
```

### Example `veilseed.toml` Policy

```toml
version = 1

[global]
default_email_domain = "example.test"
preserve_nulls = true
batch_size = 5000
auto_scrub_json = true

[subset]
root = "users"
percent = 10.0
include_upstream = true
include_downstream = true
seed = 42

# Cross-file foreign keys for directories of CSV/JSONL files
[[relations]]
from_table = "orders"
from_column = "user_id"
to_table = "users"
to_column = "id"

# Custom organization regex detectors
[[custom_rules]]
name = "employee_badge"
pattern = "^EMP-\\d{6}$"
severity = "HIGH"
strategy = "hash_token"
domain = "badge"

[tables.users.columns.email]
strategy = "fake_email"
domain = "email"

[tables.users.columns.birth_date]
strategy = "date_shift"
shift_days = 90

[tables.support_tickets.columns.payload_json]
strategy = "keep"
[tables.support_tickets.columns.payload_json.json_paths]
"$.actor.email" = "fake_email"
"$.debug_token" = "redact"
```

---

## Privacy-Preserving MCP Server (`veilseed mcp`)

Connect AI assistants (Claude Desktop, Cursor, Antigravity, etc.) to local datasets without leaking raw customer PII into LLM context windows:

```json
{
  "mcpServers": {
    "veilseed": {
      "command": "veilseed",
      "args": ["mcp"]
    }
  }
}
```

**Exposed MCP Tools (`stdio` JSON-RPC 2.0):**
- `veilseed_scan`: Returns table schemas, FK graph edges, and PII/secret risk metadata with **zero raw values**.
- `veilseed_preview`: Streams on-the-fly deterministically masked sample rows from SQLite, SQL dumps, CSV/TSV, or JSONL.
- `veilseed_run`: Generates an FK-safe subsetted and scrubbed copy into a target path.
- `veilseed_verify`: Runs post-scrub Aho-Corasick canary leak and FK integrity verification.

---

## Measured Release Benchmarks

Measured on Windows (`x86_64-pc-windows-gnu`, `rustc 1.98.1`, `veilseed.exe` 5.65 MB release build) against a 25,000-user (`100,012` total rows) 6-table SQLite database including 25,000 nested JSON payloads:

| Operation | Dataset Scope | Measured Time | Integrity |
|---|---|---|---|
| `veilseed scan --format json` | 6 tables (25k users + 50k orders + 25k JSON payloads) | **53.1 ms** | Dual-signal + JSONPath |
| `veilseed run` (full scrub) | **100,012 rows**, 16 masked columns + 25k JSON objects | **455 ms** internal (`~220k rows/s`) | **0 FK violations** |
| `veilseed run --percent 10` | **100,012 → 10,008 rows** (FK-safe closure + mask) | **220 ms** internal (`283.2 ms` wall) | **0 FK violations** |
| `veilseed verify --format html` | Aho-Corasick canary check + fidelity + HTML report | **112.9 ms** | **0 canary leaks** |

---

## Contributing & License

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).  
Licensed under the [MIT License](LICENSE).
