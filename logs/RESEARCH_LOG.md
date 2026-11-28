# Research Log — Cycle 1

> **Date:** 2026-11-28  
> **Selected Project:** `veilseed`  
> **Repository:** `https://github.com/Jay-D21/veilseed`

---

## 1. Hunting Grounds Explored

We systematically investigated developer, sysadmin, privacy, data-engineering, and AI-tooling communities across:
1. **Hacker News (`news.ycombinator.com`):**
   - *Ask HN: What developer tool do you wish existed in 2026?* (Jan 2026) — Requests for local-first visual codebase/call-graph navigation (after Sourcetrail archival) and deterministic AI guardrails.
   - *Ask HN: What painful/boring problems do you deal with?* — Compliance/privacy workflows, log/incident debugging, and eliminating expensive per-seat SaaS subscriptions.
   - *Show HN / Ask HN on Model Context Protocol (MCP)* — Pain around `stdio` black-box debugging, token bloat (500kB+ raw JSON dumps), and exposing sensitive local resources/databases to AI agents.
2. **Reddit (`r/selfhosted`, `r/opensource`, `r/devops`, `r/sysadmin`, `r/DataHoarder`, `r/LocalLLaMA`):**
   - Frustration with open-core paywalls, commercial SaaS pricing walls, unmaintained legacy utilities (`wagoodman/dive`), and brittle custom Python/bash glue scripts.
   - Data safety risks when AI coding assistants (Cursor, Copilot, etc.) index local files or query raw dev databases containing plaintext secrets/PII.
3. **Open-Source GitHub & Ecosystem Gap Audits:**
   - **Database Anonymization / Subsetting:** Audited `Tonic.ai` (enterprise SaaS, $20k–$100k+/yr), `Synthesized`, `pg_anon` (Postgres extension only), `pgEdge Anonymizer` (Postgres only), `Greenmask` (Postgres only), `datazar` (minimal script), and `sqlite-utils` (manual scripting required).
   - **Accessibility Auditing:** Audited `axe-core`, `Pa11y`, `Microsoft Accessibility Insights`, and commercial platforms (`Deque axe DevTools Pro`, `Siteimprove`).
   - **Container Layer Forensics:** Audited `wagoodman/dive` (largely unmaintained, multi-GB issues), `trivy`, `trufflehog`, `OWASP/DockSec`.
   - **PDF Redaction Security:** Audited Free Law Project `x-ray` (detection only), `unredact`, `Dangerzone` (requires Docker, full-page rasterization), and `Stirling-PDF` (heavy Java server, historically required rasterize workaround for true text removal).
   - **Code Graph / Call Graph:** Audited `CoatiSoftware/Sourcetrail` (archived 2021), `code-graph-cli`, `graphify-rust`, `crabviz`.

---

## 2. Five Distinct Problems Evaluated

| # | Domain | Problem & Existing Gap | Real-World Usefulness | "How Does This Not Exist Yet?" | OSS Community Value | Zero-Cost Local Feasibility | Total (/40) |
|---|---|---|---|---|---|---|---|
| **1** | **Data Engineering & Privacy** | **Zero-config local PII discovery, FK-safe subsetting & deterministic anonymizer for SQLite, SQL dumps, CSV & JSONL + AI MCP privacy gateway.** Enterprise tools (`Tonic.ai`, `Synthesized`) cost $20k+/yr. OSS tools (`pg_anon`, `Greenmask`, `pgEdge`) are **PostgreSQL-only**, leaving SQLite, `.sql` dumps, CSV, and JSONL users writing fragile one-off Python scripts that break foreign keys and leak PII to dev/AI environments. | **9.5** | **9.5** | **9.5** | **10.0** | **38.5** |
| **2** | **DevOps & Container Security** | **Zero-daemon OCI/Docker layer efficiency, whiteout deleted-secret forensics & Compose stack auditor.** `wagoodman/dive` (49k★) is largely unmaintained; `trivy`/`trufflehog` only dump secret alerts without layer-waste visual diffing, multi-stage fix hints, and Compose collision auditing. | **9.0** | **8.5** | **9.0** | **9.5** | **36.0** |
| **3** | **Web Accessibility (QA)** | **Autonomous behavioral accessibility crawler for keyboard traps (WCAG 2.1.2), tab-order jumps, and focus-ring pixel diffs (WCAG 2.4.7).** `axe-core` and `Pa11y` miss dynamic keyboard traps & focus visibility; `Accessibility Insights` is manual per-page; `Siteimprove`/`Deque Pro` cost $500+/mo. | **9.0** | **9.0** | **9.0** | **8.5** | **35.5** |
| **4** | **Document Privacy & Forensics** | **Forensic PDF fake-redaction auditor + selective content-stream scrubber.** `x-ray` only detects black boxes; `Dangerzone` requires Docker and rasterizes whole pages; no lightweight native binary combines forensic detection, selective destruction, and post-scrub verification. | **8.5** | **8.0** | **8.5** | **9.5** | **34.5** |
| **5** | **AI Agent / MCP Infrastructure** | **Local MCP Gateway, Token-Bloat Optimizer & Policy Firewall.** `reticle` and `mcpsnoop` focus on `stdio` sniffing; enterprise gateways (`ContextForge`, `Docker MCP Gateway`) target heavy server ops. Crowded ecosystem with rapid startup movement. | **9.0** | **7.5** | **8.5** | **9.5** | **34.5** |

---

## 3. Winning Problem Selection: **VeilSeed (`veilseed`)**

### Why #1 Won
1. **Acute, Universal Pain:** Every engineering team builds local dev/QA fixtures, shares bug-repro databases, exports CSV/JSONL analytics samples, or hooks AI coding agents up to local SQLite/data files. Almost everyone either:
   - Ships raw production PII onto developer laptops (massive GDPR/HIPAA/SOC2 liability, exacerbated by AI coding tools indexing workspaces), OR
   - Writes brittle ad-hoc scripts that break foreign-key joins, destroy statistical distributions, or fail to scrub PII nested inside JSON columns.
2. **Massive Open-Source Gap:** While PostgreSQL has `pg_anon` and `Greenmask`, **SQLite, generic SQL dumps, CSV/TSV, and JSONL have no single-binary, zero-dependency, FK-graph-aware, deterministic anonymizer + subsetter + post-scrub verifier**.
3. **Unique Technical Differentiators We Can Deliver:**
   - Single native Rust binary (`veilseed`) with bundled SQLite — **zero Docker, zero Python runtime, zero external DB server**.
   - **Cross-format consistency:** HMAC-SHA256 deterministic pseudonymization ensures `alice@corp.com` maps to the exact same fake email across `app.db`, `dump.sql`, `users.csv`, and `events.jsonl`.
   - **Bidirectional FK topological subsetting:** Traverses both downstream children and upstream lookup parents, handles self-referential/cyclic FKs, and proves integrity via `PRAGMA foreign_key_check`.
   - **Post-scrub Canary Leak Verification + Interactive HTML Lineage & Privacy Report + SARIF export**.
   - **Built-in Privacy-Preserving MCP Server (`veilseed mcp`)** so AI agents can inspect schemas, safe masked previews, and anonymized copies without ever seeing raw customer PII!
