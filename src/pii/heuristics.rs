use crate::config::MaskStrategy;
use crate::pii::PiiCategory;

/// Normalize camelCase / snake_case / kebab-case column names into lowercase tokens.
pub fn normalize_col_name(col: &str) -> String {
    let mut out = String::with_capacity(col.len() + 4);
    let chars: Vec<char> = col.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 && chars[i - 1].is_ascii_lowercase() {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else if c == '-' || c == ' ' || c == '.' {
            out.push('_');
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

pub fn classify_column_name(column: &str) -> Option<(PiiCategory, MaskStrategy, f64)> {
    let norm = normalize_col_name(column);
    let tokens: Vec<&str> = norm.split('_').filter(|t| !t.is_empty()).collect();

    let has = |needle: &str| tokens.contains(&needle) || norm == needle;
    let contains = |sub: &str| norm.contains(sub);

    // Avoid false positives on foreign key IDs like user_id, email_id, address_id
    if norm.ends_with("_id") && !has("tax_id") && !has("national_id") && !has("ssn") {
        return None;
    }

    if has("ssn") || contains("social_security") || has("sin") || has("tin") {
        return Some((PiiCategory::Ssn, MaskStrategy::FakeSsn, 0.92));
    }
    if contains("credit_card")
        || contains("card_number")
        || has("cc_num")
        || has("pan")
        || has("card_no")
    {
        return Some((PiiCategory::CreditCard, MaskStrategy::FakeCc, 0.90));
    }
    if has("iban") || contains("bank_account") || contains("routing_number") {
        return Some((PiiCategory::Iban, MaskStrategy::FakeIban, 0.90));
    }
    if contains("email") || has("e_mail") {
        return Some((PiiCategory::Email, MaskStrategy::FakeEmail, 0.94));
    }
    if has("phone")
        || contains("phone_num")
        || contains("mobile")
        || has("tel")
        || has("telephone")
        || has("cell")
    {
        return Some((PiiCategory::Phone, MaskStrategy::FakePhone, 0.90));
    }
    if has("jwt") || contains("access_token") || contains("refresh_token") {
        return Some((PiiCategory::Jwt, MaskStrategy::Redact, 0.90));
    }
    if contains("password") || contains("passwd") || contains("pass_hash") || has("pwd") {
        return Some((PiiCategory::PasswordHash, MaskStrategy::Redact, 0.92));
    }
    if contains("api_key")
        || contains("secret")
        || contains("private_key")
        || contains("auth_token")
    {
        return Some((PiiCategory::SecretToken, MaskStrategy::Redact, 0.92));
    }
    if has("ip") || contains("ip_addr") || contains("ipv4") || contains("ipv6") {
        return Some((PiiCategory::IpAddress, MaskStrategy::FakeIp, 0.88));
    }
    if has("dob") || contains("birth_date") || contains("date_of_birth") || contains("birthdate") {
        return Some((PiiCategory::DateOfBirth, MaskStrategy::DateShift, 0.88));
    }
    if contains("first_name") || has("fname") || has("given_name") {
        return Some((PiiCategory::FirstName, MaskStrategy::FakeFirstName, 0.86));
    }
    if contains("last_name") || has("lname") || has("surname") || has("family_name") {
        return Some((PiiCategory::LastName, MaskStrategy::FakeLastName, 0.86));
    }
    if has("full_name") || has("name") || has("display_name") || has("customer_name") {
        return Some((PiiCategory::FullName, MaskStrategy::FakeName, 0.78));
    }
    if has("username") || has("user_name") || has("handle") {
        return Some((PiiCategory::Username, MaskStrategy::HashToken, 0.72));
    }
    if contains("street") || has("address") || contains("addr_line") || contains("home_address") {
        return Some((PiiCategory::StreetAddress, MaskStrategy::FakeAddress, 0.84));
    }
    if has("city") || has("town") {
        return Some((PiiCategory::City, MaskStrategy::FakeCity, 0.72));
    }
    if has("zip") || contains("postal_code") || has("postcode") || has("zipcode") {
        return Some((PiiCategory::PostalCode, MaskStrategy::FakeZip, 0.80));
    }
    if contains("passport") || contains("national_id") || contains("driver_license") {
        return Some((PiiCategory::PassportOrId, MaskStrategy::HashToken, 0.85));
    }
    if has("latitude") || has("longitude") || has("lat") || has("lng") || has("lon") {
        return Some((PiiCategory::GeoCoordinate, MaskStrategy::NumericNoise, 0.75));
    }

    None
}
