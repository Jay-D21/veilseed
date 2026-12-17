use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "veilseed",
    version,
    about = "Zero-config, local-first PII discovery, FK-safe subsetting & deterministic anonymization for SQLite, SQL dumps, CSV, and JSONL."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ScanOutputFormat {
    Table,
    Json,
    Markdown,
    Sarif,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum VerifyOutputFormat {
    Table,
    Json,
    Markdown,
    Html,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum GraphOutputFormat {
    Table,
    Mermaid,
    Dot,
    Json,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Discover PII, secrets, nested JSONPaths, and FK topology in any dataset
    Scan {
        /// Path to SQLite DB, .sql dump, .csv/.tsv, .jsonl, or directory
        input: PathBuf,
        /// Max rows to sample per table/file
        #[arg(long, default_value_t = 500)]
        sample_rows: usize,
        /// Minimum confidence threshold (0.0 to 1.0)
        #[arg(long, default_value_t = 0.45)]
        min_confidence: f64,
        /// Output format
        #[arg(long, value_enum, default_value_t = ScanOutputFormat::Table)]
        format: ScanOutputFormat,
        /// Write report to file instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Exit with non-zero code (2) if any PII is detected (for CI gates)
        #[arg(long, default_value_t = false)]
        fail_on_pii: bool,
        /// Include raw sample values in report (off by default for privacy)
        #[arg(long, default_value_t = false)]
        include_values: bool,
        /// Optional veilseed.toml path to load [[custom_rules]]
        #[arg(short, long)]
        config: Option<PathBuf>,
    },

    /// Auto-generate a veilseed.toml anonymization & subsetting policy
    Init {
        /// Path to source dataset
        input: PathBuf,
        /// Output policy file path
        #[arg(short, long, default_value = "veilseed.toml")]
        output: PathBuf,
        /// Rows to sample during discovery
        #[arg(long, default_value_t = 500)]
        sample_rows: usize,
    },

    /// Execute FK-safe subsetting and deterministic anonymization
    #[command(visible_alias = "scrub", alias = "subset")]
    Run {
        /// Source dataset path
        source: PathBuf,
        /// Sanitized target output path (omit only with --in-place --yes-i-am-sure)
        #[arg(required_unless_present = "in_place")]
        target: Option<PathBuf>,
        /// Path to veilseed.toml policy (auto-inferred if omitted)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Secret key for HMAC-SHA256 deterministic pseudonymization
        #[arg(long, env = "VEILSEED_KEY")]
        key: Option<String>,
        /// Root table for FK-safe subsetting (overrides config)
        #[arg(long)]
        root: Option<String>,
        /// Percentage of root rows to keep (0.0..=100.0)
        #[arg(long)]
        percent: Option<f64>,
        /// Exact max number of root rows to keep
        #[arg(long)]
        limit: Option<usize>,
        /// SQL WHERE predicate for root table selection (SQLite)
        #[arg(long = "where")]
        where_clause: Option<String>,
        /// Deterministic seed for subset sampling (default 42)
        #[arg(long)]
        seed: Option<u64>,
        /// Override masking strategy for a column (repeatable: --mask users.email=redact)
        #[arg(long = "mask")]
        mask_overrides: Vec<String>,
        /// Mutate the source dataset in-place (requires --yes-i-am-sure)
        #[arg(long, default_value_t = false)]
        in_place: bool,
        /// Confirm destructive --in-place overwrite
        #[arg(long, default_value_t = false)]
        yes_i_am_sure: bool,
        /// Emit JSON summary instead of terminal table
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Verify zero raw PII canary leaks, FK integrity, and statistical retention
    Verify {
        /// Original source dataset
        source: PathBuf,
        /// Sanitized target dataset
        target: PathBuf,
        /// Output format (table, json, markdown, html)
        #[arg(long, value_enum, default_value_t = VerifyOutputFormat::Table)]
        format: VerifyOutputFormat,
        /// Write verification report (e.g., audit.html or audit.json) to file
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Rows to sample for canary extraction
        #[arg(long, default_value_t = 500)]
        sample_rows: usize,
        /// Fail on any residual MEDIUM/HIGH PII pattern or excessive statistical drift
        #[arg(long, default_value_t = false)]
        strict: bool,
    },

    /// Compare schemas, row counts, foreign keys, and redacted column samples
    Diff {
        /// Original source dataset
        source: PathBuf,
        /// Sanitized target dataset
        target: PathBuf,
        /// Emit JSON diff report
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Show redacted side-by-side sample comparisons per PII column
        #[arg(long, default_value_t = false)]
        samples: bool,
    },

    /// Inspect foreign-key topology, cycle detection, and topological insertion order
    Graph {
        /// Path to SQLite DB, .sql dump, or directory
        input: PathBuf,
        /// Output format (table, mermaid, dot, json)
        #[arg(long, value_enum, default_value_t = GraphOutputFormat::Table)]
        format: GraphOutputFormat,
        /// Optional output file path
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Start a local privacy-preserving MCP (Model Context Protocol) stdio server
    Mcp,

    /// Generate a realistic multi-table sample SQLite database to test VeilSeed immediately
    Demo {
        /// Output path for demo SQLite DB
        #[arg(short, long, default_value = "veilseed_demo.db")]
        output: PathBuf,
        /// Number of synthetic customer rows to generate
        #[arg(long, default_value_t = 100)]
        users: usize,
    },

    /// Run environment, SQLite, key-strength, and policy diagnostics
    Doctor {
        /// Optional veilseed.toml path to validate
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}
