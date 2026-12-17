pub mod generators;

use crate::config::{ColumnPolicy, CustomRule, MaskStrategy};
use crate::pii::{heuristics, validators, CompiledCustomRule, PiiCategory};
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::Value;
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct DeterministicMasker {
    base_mac: HmacSha256,
    default_email_domain: String,
    custom_rules: Vec<CompiledCustomRule>,
}

impl DeterministicMasker {
    pub fn new(key: impl AsRef<[u8]>, default_email_domain: Option<String>) -> Self {
        let raw_key = key.as_ref();
        let effective_key = if raw_key.is_empty() {
            b"veilseed-ephemeral-default-key-change-me"
        } else {
            raw_key
        };
        let base_mac =
            HmacSha256::new_from_slice(effective_key).expect("HMAC can take key of any size");
        Self {
            base_mac,
            default_email_domain: default_email_domain
                .unwrap_or_else(|| "example.test".to_string()),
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

    pub fn derive_bytes(&self, domain: &str, input: &str) -> [u8; 32] {
        let mut mac = self.base_mac.clone();
        mac.update(domain.as_bytes());
        mac.update(b"\x00");
        mac.update(input.as_bytes());
        let result = mac.finalize();
        let bytes = result.into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    pub fn derive_u64(&self, domain: &str, input: &str) -> u64 {
        let b = self.derive_bytes(domain, input);
        u64::from_le_bytes(b[0..8].try_into().unwrap())
    }

    pub fn mask_value(
        &self,
        input: &str,
        policy: &ColumnPolicy,
        auto_scrub_json: bool,
    ) -> Option<String> {
        // Handle nested JSONPath masking first if configured or auto-detected
        if !policy.json_paths.is_empty()
            || (auto_scrub_json && looks_like_json(input) && policy.strategy == MaskStrategy::Keep)
        {
            if let Ok(mut json_val) = serde_json::from_str::<Value>(input.trim()) {
                if !policy.json_paths.is_empty() {
                    self.apply_json_paths(&mut json_val, &policy.json_paths);
                } else {
                    self.auto_scrub_json_value(&mut json_val);
                }
                return Some(json_val.to_string());
            }
        }

        if policy.strategy == MaskStrategy::Nullify {
            return None;
        }
        if policy.strategy == MaskStrategy::Keep {
            return Some(input.to_string());
        }
        if input.is_empty() {
            return Some(String::new());
        }

        let domain = policy
            .domain
            .as_deref()
            .unwrap_or_else(|| policy.strategy.as_str());

        let masked = match policy.strategy {
            MaskStrategy::FakeName => generators::fake_full_name(self, domain, input),
            MaskStrategy::FakeFirstName => generators::fake_first_name(self, domain, input),
            MaskStrategy::FakeLastName => generators::fake_last_name(self, domain, input),
            MaskStrategy::FakeEmail => generators::fake_email(
                self,
                domain,
                input,
                policy.preserve_domain.unwrap_or(false),
                &self.default_email_domain,
            ),
            MaskStrategy::FakePhone => generators::fake_phone(self, domain, input),
            MaskStrategy::FakeAddress => generators::fake_address(self, domain, input),
            MaskStrategy::FakeCity => generators::fake_city(self, domain, input),
            MaskStrategy::FakeZip => generators::fake_zip(self, domain, input),
            MaskStrategy::FakeSsn => generators::fake_ssn(self, domain, input),
            MaskStrategy::FakeCc => generators::fake_cc(self, domain, input),
            MaskStrategy::FakeIban => generators::fake_iban(self, domain, input),
            MaskStrategy::FakeIp => generators::fake_ip(self, domain, input),
            MaskStrategy::DateShift => {
                generators::date_shift(self, domain, input, policy.shift_days.unwrap_or(90))
            }
            MaskStrategy::NumericNoise => {
                generators::numeric_noise(self, domain, input, policy.noise_pct.unwrap_or(0.15))
            }
            MaskStrategy::MaskPartial => generators::mask_partial(input),
            MaskStrategy::HashToken => {
                let bytes = self.derive_bytes(domain, input);
                format!("tok_{}", &hex::encode(bytes)[..16])
            }
            MaskStrategy::Redact => policy
                .replacement
                .clone()
                .unwrap_or_else(|| "[REDACTED]".to_string()),
            MaskStrategy::Nullify | MaskStrategy::Keep => unreachable!(),
        };

        Some(masked)
    }

    pub fn mask_by_strategy(&self, input: &str, strategy: &MaskStrategy, domain: &str) -> String {
        let pol = ColumnPolicy {
            strategy: strategy.clone(),
            domain: Some(domain.to_string()),
            preserve_domain: None,
            shift_days: None,
            noise_pct: None,
            replacement: None,
            json_paths: BTreeMap::new(),
        };
        self.mask_value(input, &pol, false)
            .unwrap_or_else(|| "[NULL]".to_string())
    }

    pub fn apply_json_paths(&self, val: &mut Value, rules: &BTreeMap<String, MaskStrategy>) {
        apply_paths_recursive(self, val, "$", rules);
    }

    /// Single-pass zero-path-allocation recursive JSON PII scrubber.
    pub fn auto_scrub_json_value(&self, val: &mut Value) {
        auto_scrub_recursive(self, val, None, 0);
    }

    pub fn mask_preview_category(&self, input: &str, category: PiiCategory) -> String {
        let strat = category.recommended_strategy();
        self.mask_by_strategy(input, &strat, category.as_str())
    }
}

/// Per-run memoization cache and UNIQUE constraint collision guard.
/// Keyed by a 64-bit domain signature to avoid per-cell String allocations on cache hits.
#[derive(Default)]
pub struct MaskMemo {
    cache: HashMap<u64, HashMap<String, String>>,
    cached_entries: usize,
    unique_used: HashMap<u64, HashSet<String>>,
}

fn fnv1a_policy_sig(policy: &ColumnPolicy) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
    };
    let domain_key = policy
        .domain
        .as_deref()
        .unwrap_or_else(|| policy.strategy.as_str());
    mix(domain_key.as_bytes());
    mix(policy.strategy.as_str().as_bytes());
    mix(&[policy.preserve_domain.unwrap_or(false) as u8]);
    mix(&policy.shift_days.unwrap_or(90).to_le_bytes());
    mix(&policy.noise_pct.unwrap_or(0.15).to_bits().to_le_bytes());
    h
}

impl MaskMemo {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mask_cached(
        &mut self,
        masker: &DeterministicMasker,
        input: &str,
        policy: &ColumnPolicy,
        auto_scrub_json: bool,
        enforce_unique: bool,
    ) -> Option<String> {
        if !policy.json_paths.is_empty()
            || policy.strategy == MaskStrategy::Nullify
            || policy.strategy == MaskStrategy::Keep
            || policy.strategy == MaskStrategy::Redact
            || input.is_empty()
        {
            return masker.mask_value(input, policy, auto_scrub_json);
        }

        let sig = fnv1a_policy_sig(policy);
        if let Some(bucket) = self.cache.get(&sig) {
            if let Some(hit) = bucket.get(input) {
                return Some(hit.clone());
            }
        }

        let mut masked = masker.mask_value(input, policy, auto_scrub_json)?;
        if enforce_unique {
            let used = self.unique_used.entry(sig).or_default();
            if !used.insert(masked.clone()) {
                let mut attempt = 1usize;
                loop {
                    let salted = format!("{input}\x01{attempt}");
                    let candidate = masker.mask_value(&salted, policy, false)?;
                    if used.insert(candidate.clone()) {
                        masked = candidate;
                        break;
                    }
                    attempt += 1;
                    if attempt > 64 {
                        break;
                    }
                }
            }
        }

        if self.cached_entries < 200_000 {
            self.cache
                .entry(sig)
                .or_default()
                .insert(input.to_string(), masked.clone());
            self.cached_entries += 1;
        }
        Some(masked)
    }
}

fn auto_scrub_recursive(
    masker: &DeterministicMasker,
    val: &mut Value,
    key_hint: Option<&str>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                auto_scrub_recursive(masker, v, Some(k.as_str()), depth + 1);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                auto_scrub_recursive(masker, item, key_hint, depth + 1);
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return;
            }
            let hint_cat = key_hint
                .and_then(heuristics::classify_column_name)
                .map(|h| h.0);
            if let Some((cat, _)) = validators::classify_value(trimmed, hint_cat) {
                let strat = cat.recommended_strategy();
                *s = masker.mask_by_strategy(trimmed, &strat, cat.as_str());
                return;
            }
            for rule in &masker.custom_rules {
                if rule.regex.is_match(trimmed) {
                    let dom = rule.domain.as_deref().unwrap_or(&rule.name);
                    *s = masker.mask_by_strategy(trimmed, &rule.strategy, dom);
                    return;
                }
            }
        }
        Value::Number(n) => {
            let hint_cat = key_hint
                .and_then(heuristics::classify_column_name)
                .map(|h| h.0);
            if matches!(
                hint_cat,
                Some(PiiCategory::GeoCoordinate | PiiCategory::PostalCode)
            ) {
                let cat = hint_cat.unwrap();
                let strat = cat.recommended_strategy();
                let masked = masker.mask_by_strategy(&n.to_string(), &strat, cat.as_str());
                if let Ok(i) = masked.parse::<i64>() {
                    *val = Value::Number(i.into());
                } else if let Ok(f) = masked.parse::<f64>() {
                    if let Some(num) = serde_json::Number::from_f64(f) {
                        *val = Value::Number(num);
                    }
                }
            }
        }
        _ => {}
    }
}

fn looks_like_json(s: &str) -> bool {
    let t = s.trim();
    (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'))
}

fn mask_json_leaf_with_strategy(
    masker: &DeterministicMasker,
    val: &mut Value,
    strat: &MaskStrategy,
) {
    match val {
        Value::String(s) => {
            if *strat == MaskStrategy::Nullify {
                *val = Value::Null;
            } else {
                *s = masker.mask_by_strategy(s, strat, strat.as_str());
            }
        }
        Value::Number(n) => {
            if *strat == MaskStrategy::Nullify {
                *val = Value::Null;
            } else if *strat == MaskStrategy::Redact {
                *val = Value::String("[REDACTED]".to_string());
            } else {
                let raw = n.to_string();
                let masked = masker.mask_by_strategy(&raw, strat, strat.as_str());
                if let Ok(i) = masked.parse::<i64>() {
                    *val = Value::Number(i.into());
                } else if let Ok(f) = masked.parse::<f64>() {
                    if let Some(num) = serde_json::Number::from_f64(f) {
                        *val = Value::Number(num);
                    }
                } else {
                    *val = Value::String(masked);
                }
            }
        }
        _ => {
            if *strat == MaskStrategy::Nullify {
                *val = Value::Null;
            } else if *strat == MaskStrategy::Redact {
                *val = Value::String("[REDACTED]".to_string());
            }
        }
    }
}

fn apply_paths_recursive(
    masker: &DeterministicMasker,
    val: &mut Value,
    path: &str,
    rules: &BTreeMap<String, MaskStrategy>,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let next_path = format!("{path}.{k}");
                if let Some(strat) = rules.get(&next_path) {
                    mask_json_leaf_with_strategy(masker, v, strat);
                } else {
                    apply_paths_recursive(masker, v, &next_path, rules);
                }
            }
        }
        Value::Array(arr) => {
            let wildcard_path = format!("{path}[*]");
            for item in arr.iter_mut() {
                if let Some(strat) = rules.get(&wildcard_path) {
                    mask_json_leaf_with_strategy(masker, item, strat);
                } else {
                    apply_paths_recursive(masker, item, &wildcard_path, rules);
                }
            }
        }
        _ => {}
    }
}
