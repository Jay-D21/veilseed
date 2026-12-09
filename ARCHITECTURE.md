# VeilSeed — Architecture (`ARCHITECTURE.md`)

## 1. System Overview & Design Principles
VeilSeed is architected as a **single-binary, zero-runtime-dependency, local-first Rust engine** with modular input/output format adapters, a unified relational + semi-structured intermediate representation, a cryptographic deterministic masking core, and an automated forensic verification layer.

```mermaid
flowchart LR
    subgraph Inputs["Source Adapters"]
        SQ[("SQLite (.db/.sqlite)")]
        SQLD["SQL Dump (.sql)"]
        CSV["CSV / TSV"]
        JSONL["JSONL / NDJSON"]
        DIR["Mixed Directory"]
    end

    subgraph Core["VeilSeed Engine"]
        SCAN["Dual-Signal PII & Secret Scanner\n(Column Heuristics + Luhn/MOD97/JWT/Entropy + JSONPath)"]
        GRAPH["Relational & Cross-File Graph\n(Bidirectional FK Closure + Cycle Handling)"]
        MASK["Deterministic HMAC-SHA256 Masker\n(Format-Preserving + Date Shift + Noise + JSONPath)"]
        VERIFY["Forensic Verifier\n(Canary Leak Scan + FK Check + Fidelity Metrics)"]
    end

    subgraph Outputs["Targets & Interfaces"]
        OUT_DB[("Sanitized SQLite / SQL / CSV / JSONL")]
        REP["Reports: Terminal / JSON / Markdown / SARIF / Interactive HTML"]
        MCP["MCP stdio Server (AI Agent Privacy Gateway)"]
    end

    Inputs --> SCAN --> GRAPH --> MASK --> OUT_DB
    OUT_DB --> VERIFY --> REP
    Core <--> MCP
```

---

## 2. Core Subsystems

### 2.1 Dual-Signal PII Discovery (`src/pii/`)
Every column or JSON field is evaluated by two complementary pipelines:
1. **Schema/Name Heuristics (`heuristics.rs`):** Normalized snake_case/camelCase token matcher mapping field names (`e_mail`, `custEmail`, `ssn`, `tax_id`, `phone_num`, `iban`, `cc_num`, `birth_date`, `street_addr`, `ip_addr`, `api_secret`, `password_hash`, etc.) to `PiiCategory` + suggested `MaskStrategy`.
2. **Content Validators (`validators.rs`):**
   - **Email:** Structural RFC-5322 subset + domain validation.
   - **Phone:** E.164 / NANP / international digit-shape validation (7–15 digits, rejecting timestamps/IDs).
   - **Credit Card:** Luhn checksum (`mod 10 == 0`) over 13–19 digit candidates with IIN prefix checks.
   - **IBAN:** Country length check + ISO-7064 MOD-97-10 checksum (`== 1`).
   - **SSN:** `AAA-GG-SSSS` area/group/serial exclusions (`000`, `666`, `900-999`).
   - **JWT:** 3 dot-separated base64url segments decoding to JSON header (`alg`/`typ`).
   - **Secrets & API Keys:** Known prefixes (`sk_live_`, `sk_test_`, `ghp_`, `gho_`, `AKIA`, `xoxb-`, `AIza`, `-----BEGIN ... PRIVATE KEY-----`) + Shannon entropy (`H >= 3.8` over >=20 chars).
   - **IPv4 / IPv6 & Geo Coordinates:** Valid octets/hex groups; coordinate bounds.
3. **Nested JSONPath Walker (`json_scan.rs`):** Detects JSON object/array strings inside SQLite `TEXT`/`JSON` columns or CSV cells, recursively traverses up to bounded depth, and records findings at `$.a.b[*].email` paths.

### 2.2 Bidirectional Foreign-Key Graph & Subsetter (`src/graph/`)
Given a set of tables/files and edges `(child_table, child_col) -> (parent_table, parent_col)`:
1. **Seed Selection:** Select initial rows for the `--root` table via `--percent`, `--limit`, or `--where` (deterministic reservoir or stride/sorted sampling with seed).
2. **Fixed-Point Bidirectional Closure:**
   - **Downstream Pass:** For every selected parent PK set, select child rows whose FK references those PKs.
   - **Upstream Pass:** For every selected child row, select any missing parent/lookup rows referenced by non-null FKs.
   - **Iterate until convergence:** Repeat downstream/upstream passes until no new primary keys are added in a pass. A `HashMap<TableName, HashSet<RowKey>>` guarantees termination even under **self-referential FKs** (`employees.manager_id -> employees.id`) and **multi-table cycles** (`A <-> B`).
3. **Topological Emission Order:** Kahn's algorithm with cycle-breaking (`PRAGMA foreign_keys = OFF` during cyclic bulk insert, followed by `PRAGMA foreign_keys = ON` and `PRAGMA foreign_key_check`).

### 2.3 Cryptographically Deterministic Masking (`src/masking/`)
All synthetic transformations derive deterministic pseudo-randomness from:
`digest = HMAC-SHA256(key, domain_tag || ":" || canonical_input)`
- **Cross-Table & Cross-Format Consistency:** Same `(key, canonical_value)` always yields identical output across SQLite tables, SQL dumps, CSVs, and JSONL logs. Domain separation (`email`, `name`, `phone`, etc.) prevents cross-type collisions, while shared entity fields (`email` in `users` and `orders`) share the exact same domain tag so joins remain 100% valid!
- **Format Preservation:**
  - `fake_phone` keeps the exact punctuation/prefix mask (e.g., `+1 (415) 555-0192` -> `+1 (734) 555-8241`).
  - `fake_cc` generates a valid Luhn-checksum synthetic card (`4111...` / `5500...`).
  - `fake_iban` computes valid MOD-97 check digits for the country code.
  - `date_shift` computes `delta_days in [-shift_days, +shift_days]` keyed on the row/entity or value, preserving chronological ordering and ISO/date formatting.
  - `numeric_noise` applies bounded deterministic multiplicative/additive perturbation keeping non-negativity when source >= 0.
  - `json_paths` mutates only matched JSONPaths while leaving unrelated JSON structure untouched.

### 2.4 Format Engines (`src/engines/`)
- **SQLite Engine (`sqlite.rs`):** Uses `rusqlite` (`bundled`), preserves tables, primary keys, unique/check/FK constraints, indexes, triggers, and views; uses chunked `INSERT` transactions (`5,000` rows/commit) with prepared statements.
- **SQL Dump Engine (`sqldump.rs`):** State-machine SQL parser supporting `CREATE TABLE` (including inline & `ALTER TABLE ... ADD CONSTRAINT FOREIGN KEY`), multi-row `INSERT INTO tbl (cols) VALUES (...), (...);`, single/double-quoted escaping, and emits clean sanitized SQL dumps or imports into SQLite.
- **CSV / TSV Engine (`csv_engine.rs`):** Streaming `csv` reader/writer preserving delimiters and headers, supporting multi-file cross-file join subsetting via `veilseed.toml` `[relations]`.
- **JSONL Engine (`jsonl_engine.rs`):** Streaming line-by-line JSON parser/emitter supporting dot-path masking, nested arrays, and cross-file join subsetting.

### 2.5 Forensic Verifier & Interactive HTML Dashboard (`src/verify/`)
1. **Canary Leak Check:** Extracts up to 2,000 distinct raw PII strings from sensitive columns in `<SOURCE>` (length >= 6 to avoid trivial tokens), hashes or searches `<TARGET>` across every table/column/JSON cell, and fails if **any** raw canary survives.
2. **Post-Scrub Residual Scan:** Scans `<TARGET>` for unexpected PII patterns.
3. **Referential Integrity Audit:** Runs `PRAGMA foreign_key_check` on SQLite targets or FK-map validation on CSV/JSONL/SQL targets.
4. **Statistical Fidelity:** Measures row retention %, NULL ratio preservation, cardinality preservation, and numeric mean drift.
5. **Interactive HTML Dashboard (`html_report.rs`):** Emits a single self-contained `.html` report with inline CSS/JS/SVG:
   - Zero-leak verification badge & compliance summary cards.
   - Interactive **SVG Foreign-Key Graph** (zoom/hover/highlight connected tables).
   - Table-by-table PII risk & strategy matrix + redacted before/after proof samples.

### 2.6 Privacy-Preserving MCP Server (`src/mcp/`)
Implements JSON-RPC 2.0 over `stdio` (`initialize`, `tools/list`, `tools/call`, `ping`) with 4 tools (`veilseed_scan`, `veilseed_preview`, `veilseed_run`, `veilseed_verify`), ensuring raw PII values are masked **before** leaving the process toward any LLM context window.
