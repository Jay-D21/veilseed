pub mod generators;

use crate::config::{ColumnPolicy, MaskStrategy};
use crate::pii::{json_scan, PiiCategory};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct DeterministicMasker {
    key: Vec<u8>,
    default_email_domain: String,
}

impl DeterministicMasker {
    pub fn new(key: impl AsRef<[u8]>, default_email_domain: Option<String>) -> Self {
        let raw_key = key.as_ref();
        let effective_key = if raw_key.is_empty() {
            b"veilseed-ephemeral-default-key-change-me".to_vec()
        } else {
            raw_key.to_vec()
        };
        Self {
            key: effective_key,
            default_email_domain: default_email_domain
                .unwrap_or_else(|| "example.test".to_string()),
        }
    }

    pub fn derive_bytes(&self, domain: &str, input: &str) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC can take key of any size");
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

    pub fn auto_scrub_json_value(&self, val: &mut Value) {
        let hits = json_scan::scan_json_value(val);
        if hits.is_empty() {
            return;
        }
        let mut rules: BTreeMap<String, MaskStrategy> = BTreeMap::new();
        for hit in hits {
            rules.insert(hit.json_path, hit.category.recommended_strategy());
        }
        apply_paths_recursive(self, val, "$", &rules);
    }

    pub fn mask_preview_category(&self, input: &str, category: PiiCategory) -> String {
        let strat = category.recommended_strategy();
        self.mask_by_strategy(input, &strat, category.as_str())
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
