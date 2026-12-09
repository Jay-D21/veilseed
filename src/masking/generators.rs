use crate::masking::DeterministicMasker;
use crate::pii::validators::luhn_checksum;
use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime};

const FIRST_NAMES: &[&str] = &[
    "Aarav", "Elena", "Marcus", "Priya", "Liam", "Sofia", "Noah", "Amara", "Lucas", "Mei", "Mateo",
    "Zara", "Ethan", "Nadia", "Julian", "Hannah", "Devon", "Yuki", "Caleb", "Ines", "Owen", "Kira",
    "Isaac", "Tessa", "Victor", "Rohan", "Claire", "Tariq", "Mina", "Felix", "Nora", "Adrian",
];

const LAST_NAMES: &[&str] = &[
    "Patel",
    "Mercer",
    "Vance",
    "Nakamura",
    "Okafor",
    "Lindqvist",
    "Morales",
    "Kowalski",
    "Bennett",
    "Alvarez",
    "Chandra",
    "Sterling",
    "Haddad",
    "Sorensen",
    "Reeves",
    "Bhattacharya",
    "Moreau",
    "Takahashi",
    "Delgado",
    "Sinclair",
    "Novak",
    "Gallagher",
    "Petrov",
    "Ibrahim",
    "Whitaker",
    "Castillo",
    "Verma",
    "Holloway",
    "Richter",
    "Keller",
    "Cho",
    "Ferreira",
];

const STREETS: &[&str] = &[
    "Maple Ave",
    "Oakridge Blvd",
    "Cedar Lane",
    "Willow Creek Dr",
    "Harbor View Rd",
    "Pinehurst Way",
    "Silver Birch St",
    "Summit Ridge Ct",
    "Meadowbrook Ln",
    "Riverstone Pkwy",
    "Highland Terrace",
    "Sunset Crest Dr",
    "Brookside Ave",
    "Ironwood St",
    "Northgate Blvd",
    "Parkview Plaza",
];

const CITIES: &[&str] = &[
    "Riverton",
    "Oakvale",
    "Northbridge",
    "Clearwater",
    "Westfield",
    "Silverton",
    "Greenhaven",
    "Fairview",
    "Kingsport",
    "Lakewood",
    "Millbrook",
    "Cedarburg",
    "Ashford",
    "Portsmouth",
    "Mapleton",
    "Sunridge",
];

pub fn fake_first_name(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_u64(domain, input);
    let mut idx = (h as usize) % FIRST_NAMES.len();
    if FIRST_NAMES[idx].eq_ignore_ascii_case(input.trim()) {
        idx = (idx + 1) % FIRST_NAMES.len();
    }
    FIRST_NAMES[idx].to_string()
}

pub fn fake_last_name(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_u64(domain, input);
    let mut idx = (h as usize) % LAST_NAMES.len();
    if LAST_NAMES[idx].eq_ignore_ascii_case(input.trim()) {
        idx = (idx + 1) % LAST_NAMES.len();
    }
    LAST_NAMES[idx].to_string()
}

pub fn fake_full_name(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_bytes(domain, input);
    let f = u64::from_le_bytes(h[0..8].try_into().unwrap());
    let l = u64::from_le_bytes(h[8..16].try_into().unwrap());
    let fi = (f as usize) % FIRST_NAMES.len();
    let mut li = (l as usize) % LAST_NAMES.len();
    let mut candidate = format!("{} {}", FIRST_NAMES[fi], LAST_NAMES[li]);
    if candidate.eq_ignore_ascii_case(input.trim()) {
        li = (li + 1) % LAST_NAMES.len();
        candidate = format!("{} {}", FIRST_NAMES[fi], LAST_NAMES[li]);
    }
    candidate
}

pub fn fake_email(
    masker: &DeterministicMasker,
    domain: &str,
    input: &str,
    preserve_domain: bool,
    default_domain: &str,
) -> String {
    const B36: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let h = masker.derive_bytes(domain, input);
    let f = u64::from_le_bytes(h[0..8].try_into().unwrap());
    let l = u64::from_le_bytes(h[8..16].try_into().unwrap());
    let mut s_val = u64::from_le_bytes(h[16..24].try_into().unwrap());
    let mut suffix = String::with_capacity(8);
    for _ in 0..8 {
        suffix.push(B36[(s_val % 36) as usize] as char);
        s_val /= 36;
    }

    let first = FIRST_NAMES[(f as usize) % FIRST_NAMES.len()].to_ascii_lowercase();
    let last = LAST_NAMES[(l as usize) % LAST_NAMES.len()].to_ascii_lowercase();

    let mail_domain = if preserve_domain {
        input
            .split('@')
            .nth(1)
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| default_domain.to_string())
    } else {
        default_domain.to_string()
    };

    format!("{first}.{last}.{suffix}@{mail_domain}")
}

/// Format-preserving deterministic phone masker (keeps punctuation and country prefix).
pub fn fake_phone(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_bytes(domain, input);
    let mut out = String::with_capacity(input.len());
    let mut digit_idx = 0usize;
    let total_digits = input.chars().filter(|c| c.is_ascii_digit()).count();

    for ch in input.chars() {
        if ch.is_ascii_digit() {
            // Preserve country prefix digit if starts with '+' and total digits > 10
            if input.trim_start().starts_with('+') && digit_idx == 0 && total_digits > 10 {
                out.push(ch);
            } else {
                let b = h[digit_idx % 32];
                let d = if digit_idx <= 1 {
                    (b % 8) + 2 // Avoid 0/1 leading area/exchange digits
                } else {
                    b % 10
                };
                out.push(char::from_digit(d as u32, 10).unwrap());
            }
            digit_idx += 1;
        } else {
            out.push(ch);
        }
    }
    if digit_idx == 0 {
        let n = u64::from_le_bytes(h[0..8].try_into().unwrap());
        return format!(
            "+1-555-{:03}-{:04}",
            200 + (n % 700),
            1000 + ((n >> 12) % 9000)
        );
    }
    out
}

pub fn fake_address(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_bytes(domain, input);
    let num = (u16::from_le_bytes(h[0..2].try_into().unwrap()) % 9800) + 100;
    let st = STREETS[(h[2] as usize) % STREETS.len()];
    format!("{num} {st}")
}

pub fn fake_city(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_u64(domain, input);
    CITIES[(h as usize) % CITIES.len()].to_string()
}

pub fn fake_zip(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_u64(domain, input);
    format!("{:05}", 10000 + (h % 89999))
}

/// Generates a non-issuable synthetic SSN in the 900-XX-XXXX reserved test range.
pub fn fake_ssn(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_bytes(domain, input);
    let a = 900 + (u16::from_le_bytes(h[0..2].try_into().unwrap()) % 99);
    let g = 10 + (h[2] % 89);
    let s = 1000 + (u16::from_le_bytes(h[3..5].try_into().unwrap()) % 8999);
    format!("{a:03}-{g:02}-{s:04}")
}

/// Generates a Luhn-valid synthetic test card preserving card brand BIN & formatting.
pub fn fake_cc(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_bytes(domain, input);
    let trimmed = input.trim();
    let first_digit = trimmed.chars().find(|c| c.is_ascii_digit());

    let (bin, total_len): ([u32; 4], usize) = match first_digit {
        Some('3') => ([3, 7, 8, 2], 15),             // Amex test prefix
        Some('5') | Some('2') => ([5, 5, 0, 0], 16), // Mastercard test prefix
        Some('6') => ([6, 0, 1, 1], 16),             // Discover test prefix
        _ => ([4, 1, 1, 1], 16),                     // Visa test prefix
    };

    let mut digits = bin.to_vec();
    let body_needed = total_len - 5;
    for &b in h.iter().take(body_needed) {
        digits.push((b % 10) as u32);
    }
    digits.push(0);
    let rem = luhn_checksum(&digits);
    let check = if rem == 0 { 0 } else { 10 - rem };
    *digits.last_mut().unwrap() = check;

    let raw: String = digits
        .iter()
        .map(|d| char::from_digit(*d, 10).unwrap())
        .collect();
    if input.contains('-') {
        if total_len == 15 {
            format!("{}-{}-{}", &raw[0..4], &raw[4..10], &raw[10..15])
        } else {
            format!(
                "{}-{}-{}-{}",
                &raw[0..4],
                &raw[4..8],
                &raw[8..12],
                &raw[12..16]
            )
        }
    } else if input.contains(' ') {
        if total_len == 15 {
            format!("{} {} {}", &raw[0..4], &raw[4..10], &raw[10..15])
        } else {
            format!(
                "{} {} {} {}",
                &raw[0..4],
                &raw[4..8],
                &raw[8..12],
                &raw[12..16]
            )
        }
    } else {
        raw
    }
}

/// Generates a MOD-97-valid synthetic IBAN preserving country code if present.
pub fn fake_iban(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_bytes(domain, input);
    let trimmed = input.trim();
    let cc = if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1].is_ascii_alphabetic()
    {
        trimmed[..2].to_ascii_uppercase()
    } else {
        "DE".to_string()
    };

    let mut bban = String::with_capacity(18);
    for i in 0..18 {
        let d = h[i % 32] % 10;
        bban.push(char::from_digit(d as u32, 10).unwrap());
    }
    let rearranged = format!("{bban}{cc}00");
    let mut rem: u32 = 0;
    for ch in rearranged.chars() {
        if let Some(d) = ch.to_digit(10) {
            rem = (rem * 10 + d) % 97;
        } else {
            let val = (ch as u32) - ('A' as u32) + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    let check = 98 - rem;
    format!("{cc}{check:02}{bban}")
}

/// Generates a deterministic synthetic IPv4 (RFC 6598 100.64.0.0/10 non-public space) or RFC 3849 IPv6.
pub fn fake_ip(masker: &DeterministicMasker, domain: &str, input: &str) -> String {
    let h = masker.derive_bytes(domain, input);
    if input.contains(':') {
        let segs: Vec<String> = (0..6)
            .map(|i| {
                let v = u16::from_le_bytes([h[i * 2], h[i * 2 + 1]]);
                format!("{v:04x}")
            })
            .collect();
        format!("2001:0db8:{}", segs.join(":"))
    } else {
        let second = 64 + (h[0] % 64);
        let third = h[1];
        let fourth = (h[2] % 253) + 1;
        format!("100.{second}.{third}.{fourth}")
    }
}

pub fn date_shift(
    masker: &DeterministicMasker,
    domain: &str,
    input: &str,
    max_shift_days: i64,
) -> String {
    let span = max_shift_days.max(1);
    let h = masker.derive_u64(domain, input);
    let mut offset = (h % ((span as u64) * 2 + 1)) as i64 - span;
    if offset == 0 {
        offset = if (h >> 8).is_multiple_of(2) {
            span
        } else {
            -span
        };
    }
    let trimmed = input.trim();

    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        let shifted = dt + Duration::days(offset);
        if trimmed.ends_with('Z') {
            return shifted.to_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        }
        return shifted.to_rfc3339();
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S") {
        return (dt + Duration::days(offset))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S") {
        return (dt + Duration::days(offset))
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
    }
    if let Ok(d) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        return (d + Duration::days(offset)).format("%Y-%m-%d").to_string();
    }
    if let Ok(d) = NaiveDate::parse_from_str(trimmed, "%m/%d/%Y") {
        return (d + Duration::days(offset)).format("%m/%d/%Y").to_string();
    }
    // Fallback if non-standard date format
    let b = masker.derive_bytes(domain, input);
    format!(
        "19{:02}-{:02}-{:02}",
        60 + (b[0] % 40),
        1 + (b[1] % 12),
        1 + (b[2] % 28)
    )
}

pub fn numeric_noise(
    masker: &DeterministicMasker,
    domain: &str,
    input: &str,
    noise_pct: f64,
) -> String {
    let trimmed = input.trim();
    if let Ok(val) = trimmed.parse::<f64>() {
        let h = masker.derive_u64(domain, input);
        let unit = ((h as f64) / (u64::MAX as f64)) * 2.0 - 1.0; // [-1.0, 1.0]
        let mut noisy = val * (1.0 + unit * noise_pct);
        if val >= 0.0 && noisy < 0.0 {
            noisy = 0.0;
        }
        if !trimmed.contains('.') {
            return format!("{}", noisy.round() as i64);
        }
        return format!("{noisy:.4}");
    }
    input.to_string()
}

pub fn mask_partial(input: &str) -> String {
    let trimmed = input.trim();
    if let Some((local, dom)) = trimmed.split_once('@') {
        let l_ch: Vec<char> = local.chars().collect();
        let prefix: String = l_ch.iter().take(1).collect();
        return format!("{prefix}***@{dom}");
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        return "****".to_string();
    }
    let first: String = chars.iter().take(2).collect();
    let last: String = chars.iter().skip(chars.len() - 2).collect();
    format!("{first}***{last}")
}
