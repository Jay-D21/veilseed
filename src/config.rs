use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MaskStrategy {
    FakeName,
    FakeFirstName,
    FakeLastName,
    FakeEmail,
    FakePhone,
    FakeAddress,
    FakeCity,
    FakeZip,
    FakeSsn,
    FakeCc,
    FakeIban,
    FakeIp,
    DateShift,
    NumericNoise,
    MaskPartial,
    HashToken,
    Redact,
    Nullify,
    Keep,
}

impl MaskStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            MaskStrategy::FakeName => "fake_name",
            MaskStrategy::FakeFirstName => "fake_first_name",
            MaskStrategy::FakeLastName => "fake_last_name",
            MaskStrategy::FakeEmail => "fake_email",
            MaskStrategy::FakePhone => "fake_phone",
            MaskStrategy::FakeAddress => "fake_address",
            MaskStrategy::FakeCity => "fake_city",
            MaskStrategy::FakeZip => "fake_zip",
            MaskStrategy::FakeSsn => "fake_ssn",
            MaskStrategy::FakeCc => "fake_cc",
            MaskStrategy::FakeIban => "fake_iban",
            MaskStrategy::FakeIp => "fake_ip",
            MaskStrategy::DateShift => "date_shift",
            MaskStrategy::NumericNoise => "numeric_noise",
            MaskStrategy::MaskPartial => "mask_partial",
            MaskStrategy::HashToken => "hash_token",
            MaskStrategy::Redact => "redact",
            MaskStrategy::Nullify => "nullify",
            MaskStrategy::Keep => "keep",
        }
    }
}

impl FromStr for MaskStrategy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fake_name" => Ok(Self::FakeName),
            "fake_first_name" => Ok(Self::FakeFirstName),
            "fake_last_name" => Ok(Self::FakeLastName),
            "fake_email" => Ok(Self::FakeEmail),
            "fake_phone" => Ok(Self::FakePhone),
            "fake_address" => Ok(Self::FakeAddress),
            "fake_city" => Ok(Self::FakeCity),
            "fake_zip" => Ok(Self::FakeZip),
            "fake_ssn" => Ok(Self::FakeSsn),
            "fake_cc" => Ok(Self::FakeCc),
            "fake_iban" => Ok(Self::FakeIban),
            "fake_ip" => Ok(Self::FakeIp),
            "date_shift" => Ok(Self::DateShift),
            "numeric_noise" => Ok(Self::NumericNoise),
            "mask_partial" => Ok(Self::MaskPartial),
            "hash_token" => Ok(Self::HashToken),
            "redact" => Ok(Self::Redact),
            "nullify" => Ok(Self::Nullify),
            "keep" => Ok(Self::Keep),
            other => anyhow::bail!("Unknown masking strategy '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub name: String,
    pub pattern: String,
    #[serde(default = "default_custom_severity")]
    pub severity: String,
    #[serde(default = "default_custom_strategy")]
    pub strategy: MaskStrategy,
    #[serde(default)]
    pub domain: Option<String>,
}

fn default_custom_severity() -> String {
    "HIGH".to_string()
}

fn default_custom_strategy() -> MaskStrategy {
    MaskStrategy::Redact
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnPolicy {
    pub strategy: MaskStrategy,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub preserve_domain: Option<bool>,
    #[serde(default)]
    pub shift_days: Option<i64>,
    #[serde(default)]
    pub noise_pct: Option<f64>,
    #[serde(default)]
    pub replacement: Option<String>,
    #[serde(default)]
    pub json_paths: BTreeMap<String, MaskStrategy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TablePolicy {
    #[serde(default)]
    pub columns: BTreeMap<String, ColumnPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubsetPolicy {
    pub root: String,
    #[serde(default)]
    pub percent: Option<f64>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub where_clause: Option<String>,
    #[serde(default = "default_true")]
    pub include_upstream: bool,
    #[serde(default = "default_true")]
    pub include_downstream: bool,
    #[serde(default = "default_seed")]
    pub seed: u64,
}

fn default_true() -> bool {
    true
}

fn default_seed() -> u64 {
    42
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelationRule {
    pub from_table: String,
    pub from_column: String,
    pub to_table: String,
    pub to_column: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GlobalPolicy {
    #[serde(default)]
    pub default_email_domain: Option<String>,
    #[serde(default)]
    pub preserve_nulls: Option<bool>,
    #[serde(default)]
    pub batch_size: Option<usize>,
    #[serde(default)]
    pub auto_scrub_json: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VeilPolicy {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub global: GlobalPolicy,
    #[serde(default)]
    pub subset: Option<SubsetPolicy>,
    #[serde(default)]
    pub relations: Vec<RelationRule>,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    #[serde(default)]
    pub tables: BTreeMap<String, TablePolicy>,
}

fn default_version() -> u32 {
    1
}

impl VeilPolicy {
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let raw = fs::read_to_string(path)?;
        let policy: VeilPolicy = toml::from_str(&raw)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn to_toml_string(&self) -> anyhow::Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.version == 0 {
            anyhow::bail!("policy version must be >= 1");
        }
        if let Some(sub) = &self.subset {
            if sub.root.trim().is_empty() {
                anyhow::bail!("subset.root cannot be empty");
            }
            if let Some(pct) = sub.percent {
                if !(0.0 < pct && pct <= 100.0) {
                    anyhow::bail!("subset.percent must be in (0.0, 100.0]");
                }
            }
            if let Some(lim) = sub.limit {
                if lim == 0 {
                    anyhow::bail!("subset.limit must be > 0");
                }
            }
        }
        for rule in &self.custom_rules {
            if rule.name.trim().is_empty() {
                anyhow::bail!("custom_rules[].name cannot be empty");
            }
            if let Err(err) = Regex::new(&rule.pattern) {
                anyhow::bail!("Invalid regex in custom_rules '{}': {err}", rule.name);
            }
        }
        for (tbl, tpol) in &self.tables {
            for (col, cpol) in &tpol.columns {
                if let Some(pct) = cpol.noise_pct {
                    if !(0.0..=1.0).contains(&pct) {
                        anyhow::bail!(
                            "tables.{tbl}.columns.{col}.noise_pct must be between 0.0 and 1.0"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Parses `table.column=strategy` (or `table.column=redact`) and applies it to the policy.
    pub fn apply_mask_override(&mut self, spec: &str) -> anyhow::Result<()> {
        let (lhs, rhs) = spec.split_once('=').ok_or_else(|| {
            anyhow::anyhow!("Invalid --mask spec '{spec}', expected table.column=strategy")
        })?;
        let (tbl, col) = lhs.split_once('.').ok_or_else(|| {
            anyhow::anyhow!("Invalid --mask target '{lhs}', expected table.column")
        })?;
        let strategy = MaskStrategy::from_str(rhs)?;
        let tpol = self.tables.entry(tbl.trim().to_string()).or_default();
        let entry = tpol
            .columns
            .entry(col.trim().to_string())
            .or_insert(ColumnPolicy {
                strategy: strategy.clone(),
                domain: None,
                preserve_domain: None,
                shift_days: None,
                noise_pct: None,
                replacement: None,
                json_paths: BTreeMap::new(),
            });
        entry.strategy = strategy;
        Ok(())
    }
}
