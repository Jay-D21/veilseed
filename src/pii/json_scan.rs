use crate::pii::{heuristics, validators, PiiCategory};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct JsonPiiHit {
    pub json_path: String,
    pub category: PiiCategory,
    pub sample: String,
}

pub fn scan_json_value(val: &Value) -> Vec<JsonPiiHit> {
    let mut hits = Vec::new();
    walk(val, "$", None, 0, &mut hits);
    hits
}

fn walk(val: &Value, path: &str, key_hint: Option<&str>, depth: usize, hits: &mut Vec<JsonPiiHit>) {
    if depth > 8 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next_path = format!("{path}.{k}");
                walk(v, &next_path, Some(k.as_str()), depth + 1, hits);
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().take(32).enumerate() {
                let next_path = format!("{path}[{idx}]");
                walk(item, &next_path, key_hint, depth + 1, hits);
            }
        }
        Value::Number(num) => {
            let hint_cat = key_hint
                .and_then(heuristics::classify_column_name)
                .map(|h| h.0);
            if matches!(
                hint_cat,
                Some(PiiCategory::GeoCoordinate | PiiCategory::PostalCode)
            ) {
                hits.push(JsonPiiHit {
                    json_path: normalize_array_path(path),
                    category: hint_cat.unwrap(),
                    sample: num.to_string(),
                });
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
                hits.push(JsonPiiHit {
                    json_path: normalize_array_path(path),
                    category: cat,
                    sample: trimmed.to_string(),
                });
            }
        }
        _ => {}
    }
}

fn normalize_array_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '[' {
            out.push_str("[*]");
            while let Some(&nc) = chars.peek() {
                chars.next();
                if nc == ']' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
