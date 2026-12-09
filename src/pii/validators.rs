use crate::pii::PiiCategory;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}$").unwrap())
}

fn ssn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{3})-(\d{2})-(\d{4})$").unwrap())
}

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
            .unwrap()
    })
}

fn dob_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(19\d\d|20[0-2]\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$").unwrap()
    })
}

pub fn is_valid_email(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() <= 254 && email_re().is_match(trimmed)
}

pub fn is_valid_ssn(s: &str) -> bool {
    let trimmed = s.trim();
    if let Some(caps) = ssn_re().captures(trimmed) {
        let area: u32 = caps[1].parse().unwrap_or(0);
        let group: u32 = caps[2].parse().unwrap_or(0);
        let serial: u32 = caps[3].parse().unwrap_or(0);
        if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
            return false;
        }
        return true;
    }
    false
}

/// Validates credit card numbers using Luhn checksum and known length/prefix bounds.
pub fn is_valid_luhn_cc(s: &str) -> bool {
    let trimmed = s.trim();
    // Reject obvious timestamps, decimals, or non-card strings
    if trimmed.contains('@') || trimmed.contains('.') || trimmed.starts_with('+') {
        return false;
    }
    let digits: Vec<u32> = trimmed
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();

    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Verify only digits, spaces, or dashes appear
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
    {
        return false;
    }
    // Check common IIN starting digits (Visa=4, MC=5/2, Amex=3, Discover=6)
    if !matches!(digits[0], 2..=6) {
        return false;
    }
    // Reject all-same digits (e.g. 4444444444444)
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }

    luhn_checksum(&digits) == 0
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

/// Validates IBAN structure + ISO 7064 MOD-97-10 checksum.
pub fn is_valid_iban(s: &str) -> bool {
    let clean: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();

    if !(15..=34).contains(&clean.len()) {
        return false;
    }
    let bytes = clean.as_bytes();
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1].is_ascii_alphabetic()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    if !clean.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }

    // Move first 4 chars to the end
    let rearranged = format!("{}{}", &clean[4..], &clean[..4]);
    let mut rem: u32 = 0;
    for ch in rearranged.chars() {
        if let Some(d) = ch.to_digit(10) {
            rem = (rem * 10 + d) % 97;
        } else if ch.is_ascii_uppercase() {
            let val = (ch as u32) - ('A' as u32) + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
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
    if trimmed.contains('@') || (trimmed.contains('.') && !trimmed.starts_with('+')) {
        return false;
    }
    // Never classify ISO dates, timestamps, or UUIDs as phone numbers
    if date_like_re().is_match(trimmed) || uuid_re().is_match(trimmed) {
        return false;
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')' | ' ' | '.'))
    {
        return false;
    }
    // Require formatting indicators (+, parens, spaces, or dashes) to avoid flagging arbitrary IDs
    let has_phone_format = trimmed.starts_with('+')
        || trimmed.contains('(')
        || trimmed.contains('-')
        || trimmed.contains(' ');
    let digit_count = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
    has_phone_format && (7..=15).contains(&digit_count)
}

pub fn is_valid_ip(s: &str) -> bool {
    let trimmed = s.trim();
    if ipv4_re().is_match(trimmed) {
        return true;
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
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    if parts.iter().any(|p| p.len() < 8) {
        return false;
    }
    let valid_b64url = |p: &str| {
        p.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    if !parts.iter().all(|p| valid_b64url(p)) {
        return false;
    }
    if let Some(hdr_bytes) = decode_b64url(parts[0]) {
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
