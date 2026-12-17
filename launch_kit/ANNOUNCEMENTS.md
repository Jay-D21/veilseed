# VeilSeed `v1.0.0` — Community Launch Kit

---

## 1. Show HN (Hacker News)

**Title:**  
`Show HN: VeilSeed – Single-binary local PII discovery, FK-safe subsetting & anonymizer (SQLite, SQL dumps, CSV, JSONL + MCP)`

**Post Text:**
Hi HN! I built **VeilSeed**, a 100% offline, MIT-licensed Rust CLI (and stdio MCP server) for discovering PII/secrets, extracting foreign-key-safe subsets, and deterministically anonymizing local datasets.

**Why I built it:**  
PostgreSQL has great OSS anonymizers like `pg_anon` and `Greenmask`, and enterprises pay $20k+/yr for platforms like Tonic.ai. But if you work with **SQLite**, **`.sql` dumps (MySQL, SQLite, PostgreSQL `COPY ... FROM stdin`)**, **CSV/TSV**, **JSONL**, or **mixed local file directories**, you usually end up writing fragile one-off Python scripts that break foreign keys, miss PII nested inside JSON columns, or leak raw customer data into dev laptops and AI coding assistants.

**What VeilSeed does in a single ~5.7 MB binary (bundled SQLite 3.46.0):**
- **Dual-Signal PII & Secret Scanner (`veilseed scan`):** Combines column-name heuristics with Luhn credit card, ISO-7064 MOD-97 IBAN, SSN, RFC-5322 email, base64url-decoded JWT header, prefix/entropy secret detection (`sk_live_`, `ghp_`, `AKIA`, PEM keys), custom regex rules (`[[custom_rules]]`), and recursive **JSONPath** scanning inside text/JSON cells. Emits Terminal, JSON, Markdown, or **SARIF 2.1.0** (`--fail-on-pii`).
- **Two-Phase FK-Safe Subsetter (`veilseed run --root users --percent 10`):** Performs fixed-point downstream + upstream closure without fanout explosion, handles self-referential FKs and multi-table cycles via Kahn's topological sort, and even supports cross-file joins across mixed CSV + JSONL directories.
- **Deterministic HMAC-SHA256 Masking:** Keyed `domain\0input` synthesis with an FNV-1a memoization cache (`MaskMemo`) and `UNIQUE` collision guards so `alice@real.com` maps to the exact same fake email across SQLite tables, `.sql` dumps, CSVs, and JSONL logs. Includes 19 format-preserving strategies (`fake_cc` Luhn, `fake_iban` MOD-97, `fake_phone`, `fake_ip` RFC 6598/5737, `date_shift`, `numeric_noise`, `json_paths`, etc.).
- **Aho-Corasick Canary Leak Verifier (`veilseed verify`):** Extracts raw source PII canaries, scans every cell/literal/JSON scalar in the target, verifies `0` FK violations, computes NULL & numeric mean drift %, and generates a self-contained interactive HTML audit dashboard (with an SVG FK graph).
- **Privacy-Preserving MCP Server (`veilseed mcp`):** Lets AI coding tools inspect schemas and masked previews without ever seeing raw PII.

On a 100,012-row 6-table SQLite database (with 25,000 nested JSON payloads), full scrubbing runs in ~455 ms (~220k rows/sec) and 10% FK-safe subsetting takes ~220 ms.

Try it in 10 seconds with the built-in synthetic demo DB:
```bash
veilseed demo -o prod.db --users 1000
veilseed scan prod.db
veilseed run prod.db dev.db --root users --percent 10 --key "dev-key"
veilseed verify prod.db dev.db --format html -o audit.html
```

Repo: https://github.com/Jay-D21/veilseed  
I'd love feedback on additional SQL dialects, masking strategies, and edge cases!

---

## 2. Reddit (`r/opensource`, `r/selfhosted`, `r/LocalLLaMA`, `r/devops`)

**Title:**  
`VeilSeed v1.0.0 (MIT): Zero-config, single-binary Rust engine for PII discovery, FK-safe subsetting & deterministic anonymization (SQLite, SQL dumps, CSV, JSONL + MCP)`

**Body:**
Sharing **VeilSeed** (`v1.0.0`, MIT License) — a free, 100% local-first open-source tool I built so teams don't have to choose between $20k+/yr enterprise masking SaaS, Postgres-only tools, or brittle scripts when creating safe dev/QA/AI datasets.

### Highlights
- **Zero dependencies & 100% offline:** Single ~5.7 MB binary with bundled SQLite 3.46.0. No Docker, no Python runtime, no external APIs.
- **Polyglot support:** SQLite (`.db`), SQL dumps (SQLite/MySQL `INSERT` and PostgreSQL `COPY ... FROM stdin`), CSV/TSV, JSONL, and mixed directories with cross-file FK rules.
- **Catches hidden secrets & nested JSON PII:** Validates Luhn CCs, MOD-97 IBANs, decoded JWT headers, Stripe/GitHub/AWS tokens, custom regex rules (`veilseed.toml`), and nested JSONPaths inside `TEXT`/`JSON` columns.
- **FK-safe subsetting + cross-format consistency:** Two-phase frontier closure keeps upstream parents + downstream children intact (including self-referential & cyclic FKs), while HMAC-SHA256 preserves joins across every table and file format.
- **Proof of zero leaks:** `veilseed verify` uses Aho-Corasick multi-pattern scanning + `PRAGMA foreign_key_check` + numeric mean drift metrics + a zero-CDN interactive HTML audit dashboard.
- **Safe AI / Local LLM workflows (`veilseed mcp`):** Built-in stdio MCP server gives AI agents schema topology and masked previews without exposing raw customer PII.

GitHub: https://github.com/Jay-D21/veilseed  
Release: https://github.com/Jay-D21/veilseed/releases/tag/v1.0.0

---

## 3. Product Hunt

**Tagline:**  
`Local-first PII discovery, FK-safe subsetting & deterministic anonymization in one binary.`

**Description:**  
VeilSeed turns sensitive production SQLite databases, SQL dumps, CSVs, and JSONL files into safe, realistic, referentially intact dev/QA/AI datasets in milliseconds—with cryptographic proof that zero raw PII survived.

**Maker's First Comment:**  
Built VeilSeed to eliminate two painful engineering problems: accidentally leaking raw customer PII/API keys onto dev laptops or LLM context windows, and breaking foreign keys with ad-hoc Python subsetting scripts. Everything runs 100% offline in a single Rust binary (~220k rows/sec), outputs SARIF 2.1.0 for CI and interactive HTML audit reports for compliance, and ships with a built-in privacy-preserving MCP server.

---

## 4. X / LinkedIn

Stop shipping raw prod SQLite DBs, CSVs, and SQL dumps to dev laptops and AI coding tools.

Meet **VeilSeed v1.0.0** — a 100% free, local-first Rust binary (MIT) that:
1. Discovers PII, secrets & nested JSONPaths (Luhn, MOD-97, JWT, entropy, custom regex)
2. Subsets graphs FK-safely (SQLite, MySQL/Postgres `COPY` dumps, CSV/JSONL)
3. Deterministically anonymizes via HMAC-SHA256 (~220k rows/s)
4. Proves 0 canary leaks with Aho-Corasick + interactive HTML audit reports
5. Runs a privacy-preserving MCP server (`veilseed mcp`) for AI agents

Zero SaaS fees. Zero Docker. Zero data leaving your machine.
https://github.com/Jay-D21/veilseed
