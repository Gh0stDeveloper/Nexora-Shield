//! `nexora-shield-server` — thin binary over the server
//! core library (Fase 3 Grupo 1).
//!
//! Loopback only, no TLS/auth yet (see `docs/SERVER.md`):
//! this binary exists so the core can be run and tested
//! end to end locally, not as a deployment. Nothing here
//! deploys anywhere; where and how the server eventually
//! runs is a later, explicit decision.

use nexora_shield_server::config::{ProtectorSigningConfig, ServerConfig};
use nexora_shield_server::http::{bind_loopback, serve};
use nexora_shield_server::{AllowAllAuthorizer, JobServer, ProductionProtector};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

fn main() {
    if let Err(message) = run() {
        eprintln!("nexora-shield-server: {message}");
        std::process::exit(1);
    }
}

// Long because every option is parsed and validated in one
// place, like the CLI's protect lane; splitting it would
// scatter the exact option errors.
#[allow(clippy::too_many_lines)]
fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_help();
        return Ok(());
    }
    let mut bind: SocketAddr = "127.0.0.1:8787"
        .parse()
        .map_err(|error| format!("default bind address is invalid: {error}"))?;
    let mut work_root: Option<PathBuf> = None;
    let mut tmpfs_root: Option<PathBuf> = None;
    let mut protector_keystore: Option<PathBuf> = None;
    let mut protector_alias: Option<String> = None;
    let mut protector_ks_pass_env: Option<String> = None;
    let mut protector_key_pass_env: Option<String> = None;
    let mut zipalign: Option<PathBuf> = None;
    let mut apksigner: Option<PathBuf> = None;
    let mut max_apk_mib: Option<usize> = None;
    let mut cloud_project_number: Option<u64> = None;

    let mut index = 0;
    while index < args.len() {
        let value = |index: usize, option: &str| -> Result<String, String> {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| format!("{option} requires a value"))
        };
        match args[index].as_str() {
            "--bind" => {
                let text = value(index, "--bind")?;
                bind = text.parse().map_err(|error| {
                    format!("--bind '{text}' is not an IP:port address: {error}")
                })?;
                index += 2;
            }
            "--work-root" => {
                work_root = Some(PathBuf::from(value(index, "--work-root")?));
                index += 2;
            }
            "--tmpfs-root" => {
                tmpfs_root = Some(PathBuf::from(value(index, "--tmpfs-root")?));
                index += 2;
            }
            "--protector-keystore" => {
                protector_keystore = Some(PathBuf::from(value(index, "--protector-keystore")?));
                index += 2;
            }
            "--protector-alias" => {
                protector_alias = Some(value(index, "--protector-alias")?);
                index += 2;
            }
            "--protector-ks-pass-env" => {
                protector_ks_pass_env = Some(value(index, "--protector-ks-pass-env")?);
                index += 2;
            }
            "--protector-key-pass-env" => {
                protector_key_pass_env = Some(value(index, "--protector-key-pass-env")?);
                index += 2;
            }
            "--zipalign" => {
                zipalign = Some(PathBuf::from(value(index, "--zipalign")?));
                index += 2;
            }
            "--apksigner" => {
                apksigner = Some(PathBuf::from(value(index, "--apksigner")?));
                index += 2;
            }
            "--max-apk-mib" => {
                let text = value(index, "--max-apk-mib")?;
                max_apk_mib = Some(text.parse::<usize>().map_err(|_| {
                    format!("--max-apk-mib expects a positive integer, got '{text}'")
                })?);
                index += 2;
            }
            "--cloud-project-number" => {
                let text = value(index, "--cloud-project-number")?;
                cloud_project_number = Some(text.parse::<u64>().map_err(|_| {
                    format!("--cloud-project-number expects a positive integer, got '{text}'")
                })?);
                index += 2;
            }
            option => return Err(format!("unknown option '{option}' (see --help)")),
        }
    }

    let work_root = work_root.ok_or_else(|| {
        "--work-root <dir> is required: job files live there, chosen explicitly".to_owned()
    })?;
    let mut config = ServerConfig::new(work_root);
    if let Some(tmpfs_root) = tmpfs_root {
        config.tmpfs_root = tmpfs_root;
    }
    if let Some(mib) = max_apk_mib {
        config.limits.max_apk_bytes = mib.saturating_mul(1024 * 1024);
    }
    config.cloud_project_number = cloud_project_number;
    if let Some(number) = cloud_project_number {
        // Wire the same number into the protect pipeline's
        // existing slot-4100 environment contract, so the
        // build and the verdict endpoint agree. The number
        // is the operator's; it is never printed.
        std::env::set_var("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER", number.to_string());
    }
    config.zipalign.clone_from(&zipalign);
    config.apksigner.clone_from(&apksigner);
    match (protector_keystore, protector_alias, protector_ks_pass_env) {
        (Some(keystore), Some(alias), Some(keystore_password_env)) => {
            config.protector_signing = Some(ProtectorSigningConfig {
                keystore,
                alias,
                keystore_password_env,
                key_password_env: protector_key_pass_env,
                min_sdk: 24,
            });
        }
        (None, None, None) => {
            if protector_key_pass_env.is_some() {
                return Err(
                    "--protector-key-pass-env requires the other --protector-* options".into(),
                );
            }
        }
        _ => {
            return Err(
                "signing option B requires --protector-keystore, --protector-alias and \
                 --protector-ks-pass-env together"
                    .into(),
            );
        }
    }

    let protector = Arc::new(ProductionProtector::new(zipalign, apksigner));
    let server = Arc::new(
        JobServer::new(config, protector, Arc::new(AllowAllAuthorizer))
            .map_err(|error| error.to_string())?,
    );
    let listener = bind_loopback(bind).map_err(|error| error.to_string())?;
    let local = listener
        .local_addr()
        .map_err(|error| format!("bound address could not be read: {error}"))?;
    println!("nexora-shield-server listening on http://{local} (loopback only)");
    println!(
        "work root: {} | tmpfs root: {} | max APK: {} bytes",
        server.config().work_root.display(),
        server.config().tmpfs_root.display(),
        server.config().limits.max_apk_bytes
    );
    println!(
        "signing option B (protector certificate): {}",
        if server.config().protector_signing.is_some() {
            "configured"
        } else {
            "not configured (option B jobs fail with that exact reason)"
        }
    );
    println!(
        "a1 attestation: {}",
        if server.cloud_project_configured() {
            "cloud project configured, but no Play Integrity verifier transport is plugged in (a1 answers not_configured exactly)"
        } else {
            "not configured (no cloud project number; a1 records not-applied, never invented)"
        }
    );
    println!("no TLS or transport authentication yet: do not expose beyond loopback");
    let _worker = server.start_worker();
    serve(&listener, &server).map_err(|error| error.to_string())
}

fn print_help() {
    println!(
        "USAGE:\n  nexora-shield-server --work-root <dir> [options]\n\n\
Options:\n\
  --bind <ip:port>              Loopback bind address (default 127.0.0.1:8787)\n\
  --work-root <dir>             Job files root (required, absolute, not under /tmp)\n\
  --tmpfs-root <dir>            RAM-backed dir for client keystore custody (default /dev/shm)\n\
  --max-apk-mib <n>             Largest input APK in MiB (default 128)\n\
  --zipalign <path>             Explicit zipalign (default: SDK discovery)\n\
  --apksigner <path>            Explicit apksigner (default: SDK discovery)\n\
  --protector-keystore <file>   Signing option B keystore (with the two options below)\n\
  --protector-alias <name>      Signing option B key alias\n\
  --protector-ks-pass-env <var> Env var holding the option B keystore password\n\
  --protector-key-pass-env <var> Env var holding the option B key password\n\
  --cloud-project-number <n>    Google Cloud project number for A1 (operator's;\n\
                                without it A1 records not-applied, never invented)\n\n\
Loopback only: no TLS or transport authentication yet (docs/SERVER.md)."
    );
}
