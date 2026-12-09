use crate::config::VeilPolicy;
use colored::Colorize;
use rusqlite::Connection;
use std::env;
use std::path::Path;

pub fn run_doctor(config_path: Option<&Path>) -> anyhow::Result<()> {
    println!("{}", "VeilSeed Diagnostics".bold().cyan());
    println!("  Version        : {}", env!("CARGO_PKG_VERSION"));

    let conn = Connection::open_in_memory()?;
    let sqlite_ver: String = conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
    println!("  SQLite Engine  : {} (bundled)", sqlite_ver.green());

    match env::var("VEILSEED_KEY") {
        Ok(k) if k.len() >= 16 => {
            println!("  VEILSEED_KEY   : {} (length {})", "OK".green(), k.len());
        }
        Ok(k) => {
            println!(
                "  VEILSEED_KEY   : {} (length {}, recommend >= 16 chars)",
                "WEAK".yellow(),
                k.len()
            );
        }
        Err(_) => {
            println!(
                "  VEILSEED_KEY   : {} (set env var or pass --key for deterministic cross-run pseudonyms)",
                "UNSET".yellow()
            );
        }
    }

    if let Some(cfg) = config_path {
        match VeilPolicy::from_file(cfg) {
            Ok(pol) => println!(
                "  Policy Config  : {} ({} table rules, {} relations)",
                "VALID".green(),
                pol.tables.len(),
                pol.relations.len()
            ),
            Err(e) => {
                println!("  Policy Config  : {} ({e})", "INVALID".red());
                anyhow::bail!("Policy validation failed");
            }
        }
    } else {
        println!("  Policy Config  : none provided (pass --config <veilseed.toml> to validate)");
    }

    let tmp_check = env::temp_dir().join("veilseed_doctor_probe.tmp");
    std::fs::write(&tmp_check, b"ok")?;
    std::fs::remove_file(&tmp_check)?;
    println!("  Temp I/O       : {}", "OK".green());

    Ok(())
}
