use crate::pii::PiiCategory;
use regex::Regex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}$").unwrap())
}

fn dob_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(19\d\d|20[0-2]\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$").unwrap()
    })
}

pub fn is_valid_email(s: &str) -> bool {
    let trimmed = s.trim();
    let b = trimmed.as_bytes();
    b.len() >= 5
        && b.len() <= 254
        && b.contains(&b'@')
        && b.contains(&b'.')
        && email_re().is_match(trimmed)
}

pub fn is_valid_ssn(s: &str) -> bool {
    let b = s.trim().as_bytes();
    if b.len() != 11 || b[3] != b'-' || b[6] != b'-' {
        return false;
    }
    if !b[0..3].iter().all(u8::is_ascii_digit)
        || !b[4..6].iter().all(u8::is_ascii_digit)
        || !b[7..11].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let area = (b[0] - b'0') as u32 * 100 + (b[1] - b'0') as u32 * 10 + (b[2] - b'0') as u32;
    let group = (b[4] - b'0') as u32 * 10 + (b[5] - b'0') as u32;
    let serial = (b[7] - b'0') as u32 * 1000
        + (b[8] - b'0') as u32 * 100
        + (b[9] - b'0') as u32 * 10
        + (b[10] - b'0') as u32;
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// Validates credit card numbers using Luhn checksum and known length/prefix bounds.
pub fn is_valid_luhn_cc(s: &str) -> bool {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 13 || bytes.len() > 26 || !bytes[0].is_ascii_digit() {
        return false;
    }
    let mut digits = [0u32; 19];
    let mut count = 0usize;
    for &b in bytes {
        if b.is_ascii_digit() {
            if count >= 19 {
                return false;
            }
            digits[count] = (b - b'0') as u32;
            count += 1;
        } else if b != b' ' && b != b'-' {
            return false;
        }
    }
    if !(13..=19).contains(&count) {
        return false;
    }
    let slice = &digits[..count];
    if !matches!(slice[0], 2..=6) || slice.iter().all(|&d| d == slice[0]) {
        return false;
    }
    luhn_checksum(slice) == 0
}

pub fn luhn_checksum(digits: &[u32]) -> u32 {
    let mut sum = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10
}

/// Validates IBAN structure + ISO 7064 MOD-97-10 checksum (zero heap allocations).
pub fn is_valid_iban(s: &str) -> bool {
    let trimmed = s.trim();
    let raw_bytes = trimmed.as_bytes();
    if raw_bytes.len() < 15
        || !raw_bytes[0].is_ascii_alphabetic()
        || !raw_bytes[1].is_ascii_alphabetic()
        || !raw_bytes[2].is_ascii_digit()
        || !raw_bytes[3].is_ascii_digit()
    {
        return false;
    }

    let mut buf = [0u8; 34];
    let mut len = 0usize;
    for &b in raw_bytes {
        if b.is_ascii_whitespace() {
            continue;
        }
        if !b.is_ascii_alphanumeric() || len >= 34 {
            return false;
        }
        buf[len] = b.to_ascii_uppercase();
        len += 1;
    }
    if !(15..=34).contains(&len) {
        return false;
    }

    let mut rem: u32 = 0;
    for &b in buf[4..len].iter().chain(buf[..4].iter()) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + (b - b'0') as u32) % 97;
        } else {
            let val = (b - b'A') as u32 + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    rem == 1
}

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").unwrap()
    })
}

fn date_like_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?|\d{2}/\d{2}/\d{4})$")
            .unwrap()
    })
}

pub fn is_valid_date_or_dob(s: &str) -> bool {
    let trimmed = s.trim();
    dob_re().is_match(trimmed) || date_like_re().is_match(trimmed)
}

pub fn is_valid_phone(s: &str) -> bool {
    let trimmed = s.trim();
    let b = trimmed.as_bytes();
    if b.len() < 7 || b.len() > 26 || !(b[0].is_ascii_digit() || b[0] == b'+' || b[0] == b'(') {
        return false;
    }
    if trimmed.contains('@') || (trimmed.contains('.') && !trimmed.starts_with('+')) {
        return false;
    }
    // Never classify ISO dates, timestamps, or UUIDs as phone numbers
    if date_like_re().is_match(trimmed) || uuid_re().is_match(trimmed) {
        return false;
    }
    let mut has_phone_format = false;
    let mut digit_count = 0usize;
    for &ch in b {
        if ch.is_ascii_digit() {
            digit_count += 1;
        } else if matches!(ch, b'+' | b'-' | b'(' | b')' | b' ') {
            has_phone_format = true;
        } else if ch != b'.' {
            return false;
        }
    }
    has_phone_format && (7..=15).contains(&digit_count)
}

pub fn is_valid_ip(s: &str) -> bool {
    let trimmed = s.trim();
    let b = trimmed.as_bytes();
    if b.len() >= 7 && b.len() <= 15 && b[0].is_ascii_digit() && trimmed.contains('.') {
        return trimmed.parse::<Ipv4Addr>().is_ok();
    }
    trimmed.contains(':') && trimmed.parse::<std::net::Ipv6Addr>().is_ok()
}

fn decode_b64url(input: &str) -> Option<Vec<u8>> {
    let mut val = 0u32;
    let mut valb = -8i32;
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    for &b in input.as_bytes() {
        let d = match b {
            b'A'..=b'Z' => (b - b'A') as i32,
            b'a'..=b'z' => (b - b'a' + 26) as i32,
            b'0'..=b'9' => (b - b'0' + 52) as i32,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        val = (val << 6) | (d as u32);
        valb += 6;
        if valb >= 0 {
            out.push(((val >> valb) & 0xFF) as u8);
            valb -= 8;
        }
    }
    Some(out)
}

pub fn is_valid_jwt(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 26 || !trimmed.starts_with("eyJ") {
        return false;
    }
    let mut iter = trimmed.split('.');
    let (Some(p0), Some(p1), Some(p2), None) = (iter.next(), iter.next(), iter.next(), iter.next())
    else {
        return false;
    };
    if p0.len() < 8 || p1.len() < 8 || p2.len() < 8 {
        return false;
    }
    let valid_b64url = |p: &str| {
        p.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    };
    if !valid_b64url(p0) || !valid_b64url(p1) || !valid_b64url(p2) {
        return false;
    }
    if let Some(hdr_bytes) = decode_b64url(p0) {
        if let Ok(hdr_str) = std::str::from_utf8(&hdr_bytes) {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(hdr_str)
            {
                return map.contains_key("alg") || map.contains_key("typ");
            }
        }
    }
    false
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    if s.is_ascii() {
        let mut counts = [0usize; 128];
        let bytes = s.as_bytes();
        for &b in bytes {
            counts[b as usize] += 1;
        }
        let len = bytes.len() as f64;
        return counts.iter().filter(|&&c| c > 0).fold(0.0, |acc, &cnt| {
            let p = cnt as f64 / len;
            acc - p * p.log2()
        });
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
        total += 1;
    }
    let len = total as f64;
    counts.values().fold(0.0, |acc, &cnt| {
        let p = cnt as f64 / len;
        acc - p * p.log2()
    })
}

pub fn detect_secret_token(s: &str) -> Option<&'static str> {
    let trimmed = s.trim();
    let prefixes = [
        ("sk_live_", "stripe_live_key"),
        ("sk_test_", "stripe_test_key"),
        ("rk_live_", "stripe_restricted_key"),
        ("pk_live_", "stripe_pub_key"),
        ("ghp_", "github_pat"),
        ("gho_", "github_oauth"),
        ("ghu_", "github_user_token"),
        ("ghs_", "github_server_token"),
        ("github_pat_", "github_fine_pat"),
        ("AKIA", "aws_access_key"),
        ("ASIA", "aws_sts_key"),
        ("xoxb-", "slack_bot_token"),
        ("xoxp-", "slack_user_token"),
        ("xoxa-", "slack_app_token"),
        ("AIza", "google_api_key"),
        ("sk-proj-", "openai_project_key"),
        ("sk-ant-", "anthropic_api_key"),
        ("hf_", "huggingface_token"),
        ("-----BEGIN ", "pem_private_key"),
        ("Bearer ", "bearer_token"),
    ];
    for (prefix, label) in prefixes {
        if trimmed.starts_with(prefix) && trimmed.len() >= 16 {
            return Some(label);
        }
    }
    // Detect embedded credentials in connection strings (e.g. postgres://user:pass@host)
    if let Some(scheme_pos) = trimmed.find("://") {
        let rest = &trimmed[scheme_pos + 3..];
        if let Some(at_pos) = rest.find('@') {
            if rest[..at_pos].contains(':') && !rest.contains(' ') {
                return Some("uri_embedded_credentials");
            }
        }
    }
    if trimmed.len() >= 32
        && !trimmed.contains(' ')
        && !trimmed.contains('/')
        && !trimmed.contains('@')
        && !uuid_re().is_match(trimmed)
        && shannon_entropy(trimmed) >= 4.2
    {
        return Some("high_entropy_secret");
    }
    None
}

pub fn classify_value(
    value: &str,
    column_hint: Option<PiiCategory>,
) -> Option<(PiiCategory, String)> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("[REDACTED]")
        || trimmed.eq_ignore_ascii_case("REDACTED")
        || trimmed.chars().all(|c| c == '*')
    {
        return None;
    }
    if is_valid_jwt(trimmed) {
        return Some((PiiCategory::Jwt, "jwt_3part_structure".to_string()));
    }
    if let Some(secret_kind) = detect_secret_token(value) {
        return Some((PiiCategory::SecretToken, format!("secret:{}", secret_kind)));
    }
    if is_valid_email(value) {
        return Some((PiiCategory::Email, "rfc_email_match".to_string()));
    }
    if is_valid_ssn(value) {
        return Some((PiiCategory::Ssn, "ssn_area_group_valid".to_string()));
    }
    if is_valid_iban(value) {
        return Some((PiiCategory::Iban, "iban_mod97_valid".to_string()));
    }
    if is_valid_luhn_cc(value) {
        return Some((PiiCategory::CreditCard, "luhn_checksum_valid".to_string()));
    }
    if column_hint == Some(PiiCategory::DateOfBirth) && is_valid_date_or_dob(value) {
        return Some((PiiCategory::DateOfBirth, "iso_dob_match".to_string()));
    }
    if is_valid_ip(value) {
        return Some((PiiCategory::IpAddress, "ip_addr_parse".to_string()));
    }
    if is_valid_phone(value) {
        return Some((PiiCategory::Phone, "phone_format_match".to_string()));
    }
    if let Some(hint) = column_hint {
        if hint == PiiCategory::DateOfBirth && is_valid_date_or_dob(value) {
            return Some((PiiCategory::DateOfBirth, "iso_dob_match".to_string()));
        }
        if matches!(
            hint,
            PiiCategory::FullName
                | PiiCategory::FirstName
                | PiiCategory::LastName
                | PiiCategory::StreetAddress
                | PiiCategory::City
                | PiiCategory::PostalCode
                | PiiCategory::Username
                | PiiCategory::PasswordHash
                | PiiCategory::PassportOrId
                | PiiCategory::GeoCoordinate
        ) {
            return Some((hint, "column_context_confirmed".to_string()));
        }
    }
    None
}
