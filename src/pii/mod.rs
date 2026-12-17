pub mod heuristics;
pub mod json_scan;
pub mod validators;

use crate::config::{CustomRule, MaskStrategy};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiCategory {
    Email,
    Phone,
    Ssn,
    CreditCard,
    Iban,
    IpAddress,
    FullName,
    FirstName,
    LastName,
    Username,
    StreetAddress,
    City,
    PostalCode,
    DateOfBirth,
    SecretToken,
    Jwt,
    PasswordHash,
    GeoCoordinate,
    PassportOrId,
    Custom,
}

impl PiiCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            PiiCategory::Email => "email",
            PiiCategory::Phone => "phone",
            PiiCategory::Ssn => "ssn",
            PiiCategory::CreditCard => "credit_card",
            PiiCategory::Iban => "iban",
            PiiCategory::IpAddress => "ip_address",
            PiiCategory::FullName => "full_name",
            PiiCategory::FirstName => "first_name",
            PiiCategory::LastName => "last_name",
            PiiCategory::Username => "username",
            PiiCategory::StreetAddress => "street_address",
            PiiCategory::City => "city",
            PiiCategory::PostalCode => "postal_code",
            PiiCategory::DateOfBirth => "date_of_birth",
            PiiCategory::SecretToken => "secret_token",
            PiiCategory::Jwt => "jwt",
            PiiCategory::PasswordHash => "password_hash",
            PiiCategory::GeoCoordinate => "geo_coordinate",
            PiiCategory::PassportOrId => "passport_or_id",
            PiiCategory::Custom => "custom_rule",
        }
    }

    pub fn severity(&self) -> &'static str {
        match self {
            PiiCategory::Ssn
            | PiiCategory::CreditCard
            | PiiCategory::Iban
            | PiiCategory::SecretToken
            | PiiCategory::Jwt
            | PiiCategory::PasswordHash
            | PiiCategory::PassportOrId
            | PiiCategory::Custom => "HIGH",
            PiiCategory::Email
            | PiiCategory::Phone
            | PiiCategory::FullName
            | PiiCategory::FirstName
            | PiiCategory::LastName
            | PiiCategory::StreetAddress
            | PiiCategory::DateOfBirth
            | PiiCategory::IpAddress => "MEDIUM",
            PiiCategory::Username
            | PiiCategory::City
            | PiiCategory::PostalCode
            | PiiCategory::GeoCoordinate => "LOW",
        }
    }

    pub fn recommended_strategy(&self) -> MaskStrategy {
        match self {
            PiiCategory::Email => MaskStrategy::FakeEmail,
            PiiCategory::Phone => MaskStrategy::FakePhone,
            PiiCategory::Ssn => MaskStrategy::FakeSsn,
            PiiCategory::CreditCard => MaskStrategy::FakeCc,
            PiiCategory::Iban => MaskStrategy::FakeIban,
            PiiCategory::IpAddress => MaskStrategy::FakeIp,
            PiiCategory::FullName => MaskStrategy::FakeName,
            PiiCategory::FirstName => MaskStrategy::FakeFirstName,
            PiiCategory::LastName => MaskStrategy::FakeLastName,
            PiiCategory::Username => MaskStrategy::HashToken,
            PiiCategory::StreetAddress => MaskStrategy::FakeAddress,
            PiiCategory::City => MaskStrategy::FakeCity,
            PiiCategory::PostalCode => MaskStrategy::FakeZip,
            PiiCategory::DateOfBirth => MaskStrategy::DateShift,
            PiiCategory::SecretToken | PiiCategory::Jwt | PiiCategory::PasswordHash => {
                MaskStrategy::Redact
            }
            PiiCategory::GeoCoordinate => MaskStrategy::NumericNoise,
            PiiCategory::PassportOrId => MaskStrategy::HashToken,
            PiiCategory::Custom => MaskStrategy::Redact,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiFinding {
    pub table: String,
    pub column: String,
    pub json_path: Option<String>,
    pub category: PiiCategory,
    pub confidence: f64,
    pub severity: String,
    pub recommended_strategy: MaskStrategy,
    pub matched_rows: usize,
    pub sampled_rows: usize,
    pub signals: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub sample_values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub source: String,
    pub format: String,
    pub tables_scanned: usize,
    pub total_rows_sampled: usize,
    pub findings: Vec<PiiFinding>,
    pub json_paths_detected: usize,
}

#[derive(Default)]
struct ColumnEvidence {
    sampled_non_null: usize,
    category_hits: HashMap<PiiCategory, usize>,
    signals: HashMap<PiiCategory, Vec<String>>,
    samples: HashMap<PiiCategory, Vec<String>>,
    json_hits: BTreeMap<(String, PiiCategory), (usize, Vec<String>)>,
}

#[derive(Clone)]
pub struct CompiledCustomRule {
    pub name: String,
    pub regex: Regex,
    pub severity: String,
    pub strategy: MaskStrategy,
    pub domain: Option<String>,
}

pub struct PiiScanner {
    pub min_confidence: f64,
    pub include_values: bool,
    pub custom_rules: Vec<CompiledCustomRule>,
}

impl Default for PiiScanner {
    fn default() -> Self {
        Self {
            min_confidence: 0.45,
            include_values: false,
            custom_rules: Vec::new(),
        }
    }
}

impl PiiScanner {
    pub fn new(min_confidence: f64, include_values: bool) -> Self {
        Self {
            min_confidence,
            include_values,
            custom_rules: Vec::new(),
        }
    }

    pub fn with_custom_rules(mut self, rules: &[CustomRule]) -> anyhow::Result<Self> {
        self.custom_rules.clear();
        for r in rules {
            self.custom_rules.push(CompiledCustomRule {
                name: r.name.clone(),
                regex: Regex::new(&r.pattern)?,
                severity: r.severity.to_ascii_uppercase(),
                strategy: r.strategy.clone(),
                domain: r.domain.clone(),
            });
        }
        Ok(self)
    }

    pub fn scan_column(
        &self,
        table: &str,
        column: &str,
        values: &[Option<String>],
    ) -> Vec<PiiFinding> {
        let mut ev = ColumnEvidence::default();
        let name_hint = heuristics::classify_column_name(column);

        for val in values.iter().flatten() {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            ev.sampled_non_null += 1;

            // Check if value looks like nested JSON
            if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'))
            {
                if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                    let nested = json_scan::scan_json_value(&json_val);
                    for hit in nested {
                        let entry = ev
                            .json_hits
                            .entry((hit.json_path, hit.category))
                            .or_insert_with(|| (0, Vec::new()));
                        entry.0 += 1;
                        if self.include_values && entry.1.len() < 3 {
                            entry.1.push(hit.sample);
                        }
                    }
                    continue;
                }
            }

            if let Some((cat, sig)) =
                validators::classify_value(trimmed, name_hint.as_ref().map(|h| h.0))
            {
                *ev.category_hits.entry(cat).or_insert(0) += 1;
                let sigs = ev.signals.entry(cat).or_default();
                if !sigs.contains(&sig) {
                    sigs.push(sig);
                }
                if self.include_values {
                    let s = ev.samples.entry(cat).or_default();
                    if s.len() < 3 {
                        s.push(trimmed.to_string());
                    }
                }
            }
        }

        let mut findings = Vec::new();

        // Check custom regex rules against non-null cell values (high priority!)
        if !self.custom_rules.is_empty() && ev.sampled_non_null > 0 {
            for rule in &self.custom_rules {
                let mut rule_hits = 0usize;
                let mut rule_samples = Vec::new();
                for val in values.iter().flatten() {
                    let t = val.trim();
                    if !t.is_empty() && rule.regex.is_match(t) {
                        rule_hits += 1;
                        if self.include_values && rule_samples.len() < 3 {
                            rule_samples.push(t.to_string());
                        }
                    }
                }
                if rule_hits > 0 {
                    let ratio = rule_hits as f64 / ev.sampled_non_null as f64;
                    let conf = (0.75 + 0.24 * ratio.min(1.0)).min(0.99);
                    if conf >= self.min_confidence {
                        findings.push(PiiFinding {
                            table: table.to_string(),
                            column: column.to_string(),
                            json_path: None,
                            category: PiiCategory::Custom,
                            confidence: (conf * 100.0).round() / 100.0,
                            severity: rule.severity.clone(),
                            recommended_strategy: rule.strategy.clone(),
                            matched_rows: rule_hits,
                            sampled_rows: ev.sampled_non_null,
                            signals: vec![format!("custom_rule:{}", rule.name)],
                            sample_values: rule_samples,
                        });
                    }
                }
            }
        }

        // Emit column-level findings
        if !ev.category_hits.is_empty() {
            // Choose dominant content category or combine with name heuristic
            let mut ranked: Vec<(PiiCategory, usize)> = ev.category_hits.into_iter().collect();
            ranked.sort_by_key(|a| std::cmp::Reverse(a.1));

            if let Some((top_cat, hits)) = ranked.into_iter().next() {
                let ratio = if ev.sampled_non_null > 0 {
                    hits as f64 / ev.sampled_non_null as f64
                } else {
                    0.0
                };
                let mut confidence = 0.50 + 0.45 * ratio.min(1.0);
                let mut signals = ev.signals.remove(&top_cat).unwrap_or_default();
                if let Some((hint_cat, _, hint_conf)) = name_hint {
                    if hint_cat == top_cat {
                        confidence = (confidence + hint_conf * 0.2).min(0.99);
                        signals.push(format!("column_name_match:{}", column));
                    }
                }
                if confidence >= self.min_confidence {
                    findings.push(PiiFinding {
                        table: table.to_string(),
                        column: column.to_string(),
                        json_path: None,
                        category: top_cat,
                        confidence: (confidence * 100.0).round() / 100.0,
                        severity: top_cat.severity().to_string(),
                        recommended_strategy: top_cat.recommended_strategy(),
                        matched_rows: hits,
                        sampled_rows: ev.sampled_non_null,
                        signals,
                        sample_values: ev.samples.remove(&top_cat).unwrap_or_default(),
                    });
                }
            }
        } else if let Some((hint_cat, _, hint_conf)) = name_hint {
            // Name-only heuristic (e.g., empty table or free-form name/address strings)
            let conf = if ev.sampled_non_null == 0 {
                (hint_conf * 0.85).min(0.85)
            } else {
                hint_conf
            };
            if conf >= self.min_confidence {
                findings.push(PiiFinding {
                    table: table.to_string(),
                    column: column.to_string(),
                    json_path: None,
                    category: hint_cat,
                    confidence: (conf * 100.0).round() / 100.0,
                    severity: hint_cat.severity().to_string(),
                    recommended_strategy: hint_cat.recommended_strategy(),
                    matched_rows: ev.sampled_non_null,
                    sampled_rows: ev.sampled_non_null,
                    signals: vec![format!("column_name_semantic:{}", column)],
                    sample_values: Vec::new(),
                });
            }
        }

        // Emit nested JSONPath findings
        for ((jpath, cat), (hits, samples)) in ev.json_hits {
            let ratio = if ev.sampled_non_null > 0 {
                hits as f64 / ev.sampled_non_null as f64
            } else {
                0.0
            };
            let confidence = (0.65 + 0.34 * ratio.min(1.0)).min(0.99);
            if confidence >= self.min_confidence {
                findings.push(PiiFinding {
                    table: table.to_string(),
                    column: column.to_string(),
                    json_path: Some(jpath),
                    category: cat,
                    confidence: (confidence * 100.0).round() / 100.0,
                    severity: cat.severity().to_string(),
                    recommended_strategy: cat.recommended_strategy(),
                    matched_rows: hits,
                    sampled_rows: ev.sampled_non_null,
                    signals: vec!["nested_json_path".to_string()],
                    sample_values: if self.include_values {
                        samples
                    } else {
                        Vec::new()
                    },
                });
            }
        }

        findings
    }
}

/// Mask a string safely for display in diagnostics without leaking raw PII.
pub fn redact_preview(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 4 {
        return "****".to_string();
    }
    let first: String = chars.iter().take(2).collect();
    let last: String = chars.iter().skip(chars.len() - 2).collect();
    format!("{first}***{last}")
}
