use crate::pii::validators::luhn_checksum;
use rusqlite::{params, Connection};
use std::fs;
use std::path::Path;

pub fn create_demo_database(path: &Path, num_users: usize) -> anyhow::Result<()> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut conn = Connection::open(path)?;
    conn.execute_batch(
        "
        PRAGMA foreign_keys = ON;

        CREATE TABLE organizations (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            plan TEXT NOT NULL,
            billing_email TEXT NOT NULL
        );

        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            org_id INTEGER NOT NULL REFERENCES organizations(id),
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            phone TEXT NOT NULL,
            ssn TEXT NOT NULL,
            birth_date TEXT NOT NULL,
            street_address TEXT NOT NULL,
            city TEXT NOT NULL,
            zip_code TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE employees (
            id INTEGER PRIMARY KEY,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            manager_id INTEGER REFERENCES employees(id)
        );

        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            sku TEXT NOT NULL,
            title TEXT NOT NULL,
            price_cents INTEGER NOT NULL
        );

        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            product_id INTEGER NOT NULL REFERENCES products(id),
            customer_email TEXT NOT NULL,
            card_number TEXT NOT NULL,
            total_cents INTEGER NOT NULL,
            status TEXT NOT NULL
        );

        CREATE TABLE support_tickets (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            subject TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );
        ",
    )?;

    let tx = conn.transaction()?;

    let orgs = [
        (1, "Acme Cloud Inc", "enterprise", "billing@acmecorp.com"),
        (2, "Northstar Logistics", "growth", "ap@northstar.io"),
        (3, "Helios Biotech", "enterprise", "finance@heliosbio.org"),
        (4, "Boreal Studio", "starter", "admin@boreal.dev"),
    ];
    for (id, name, plan, email) in orgs {
        tx.execute(
            "INSERT INTO organizations (id, name, plan, billing_email) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, plan, email],
        )?;
    }

    let products = [
        (1, "SKU-100", "Enterprise Seat License", 4900),
        (2, "SKU-200", "Hardware Security Key", 5500),
        (3, "SKU-300", "Dedicated Compliance Audit", 19900),
        (4, "SKU-400", "API Quota Pack 1M", 2900),
    ];
    for (id, sku, title, price) in products {
        tx.execute(
            "INSERT INTO products (id, sku, title, price_cents) VALUES (?1, ?2, ?3, ?4)",
            params![id, sku, title, price],
        )?;
    }

    // Self-referential employees table
    let employees = [
        (1, "Victoria Sterling", "v.sterling@acmecorp.com", None),
        (2, "Marcus Vance", "m.vance@acmecorp.com", Some(1i64)),
        (3, "Priya Chandra", "p.chandra@acmecorp.com", Some(2i64)),
        (4, "Liam Okafor", "l.okafor@acmecorp.com", Some(2i64)),
    ];
    for (id, name, email, mgr) in employees {
        tx.execute(
            "INSERT INTO employees (id, full_name, email, manager_id) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, email, mgr],
        )?;
    }

    let firsts = [
        "Alice", "Bob", "Carlos", "Diana", "Edward", "Fatima", "George", "Helena", "Ivan", "Julia",
    ];
    let lasts = [
        "Johnson", "Smith", "Garcia", "Chen", "Patel", "Kowalski", "Nguyen", "Miller", "Brown",
        "Lee",
    ];
    let cities = ["Austin", "Seattle", "Boston", "Denver", "Chicago"];

    for i in 1..=num_users {
        let f = firsts[i % firsts.len()];
        let l = lasts[(i * 3) % lasts.len()];
        let full_name = format!("{f} {l}");
        let email = format!(
            "{}.{}.{}@realcustomer.com",
            f.to_lowercase(),
            l.to_lowercase(),
            i
        );
        let phone = format!("+1 (415) 555-{:04}", 1000 + (i % 8999));
        let ssn = format!(
            "{:03}-{:02}-{:04}",
            100 + (i % 500),
            10 + (i % 80),
            1000 + (i % 8999)
        );
        let dob = format!(
            "19{:02}-{:02}-{:02}",
            75 + (i % 24),
            1 + (i % 12),
            1 + (i % 28)
        );
        let addr = format!("{} Market Street", 100 + i * 7);
        let city = cities[i % cities.len()];
        let zip = format!("{:05}", 94100 + (i % 800));
        let ip = format!("172.16.{}.{}", (i / 200) % 250 + 1, (i % 250) + 1);
        let org_id = ((i - 1) % 4) + 1;

        tx.execute(
            "INSERT INTO users (id, org_id, full_name, email, phone, ssn, birth_date, street_address, city, zip_code, ip_address, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, '2025-09-15 10:30:00')",
            params![i as i64, org_id as i64, full_name, email, phone, ssn, dob, addr, city, zip, ip],
        )?;

        // 2 orders per user, referencing same email to demonstrate cross-table deterministic pseudonymization
        for k in 0..2 {
            let oid = (i - 1) * 2 + k + 1;
            let prod_id = ((oid - 1) % 4) + 1;
            let cc = make_valid_luhn_demo_cc(i, k);
            tx.execute(
                "INSERT INTO orders (id, user_id, product_id, customer_email, card_number, total_cents, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    oid as i64,
                    i as i64,
                    prod_id as i64,
                    email,
                    cc,
                    4900 * (k as i64 + 1),
                    if k == 0 { "paid" } else { "shipped" }
                ],
            )?;
        }

        // Support ticket with nested JSON PII + secret token trap
        let ticket_json = serde_json::json!({
            "ticket_ref": format!("TKT-{i:04}"),
            "actor": {
                "email": email,
                "contact_phone": phone,
                "client_ip": ip
            },
            "debug_token": format!("sk_live_demo_{i:06}abcdef123456"),
            "notes": "Customer requested invoice copy"
        })
        .to_string();

        tx.execute(
            "INSERT INTO support_tickets (id, user_id, subject, payload_json) VALUES (?1, ?2, ?3, ?4)",
            params![i as i64, i as i64, format!("Billing inquiry #{i}"), ticket_json],
        )?;
    }

    tx.commit()?;
    Ok(())
}

fn make_valid_luhn_demo_cc(seed_a: usize, seed_b: usize) -> String {
    let mut digits = vec![4u32, 5, 3, 2];
    let mut x = (seed_a * 7919 + seed_b * 104729 + 12345) as u64;
    for _ in 0..11 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        digits.push(((x >> 32) % 10) as u32);
    }
    digits.push(0);
    let rem = luhn_checksum(&digits);
    let check = if rem == 0 { 0 } else { 10 - rem };
    *digits.last_mut().unwrap() = check;
    let raw: String = digits
        .iter()
        .map(|d| char::from_digit(*d, 10).unwrap())
        .collect();
    format!(
        "{}-{}-{}-{}",
        &raw[0..4],
        &raw[4..8],
        &raw[8..12],
        &raw[12..16]
    )
}
