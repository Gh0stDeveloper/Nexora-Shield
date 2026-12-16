//! `nexora-shield-server` — thin binary over the server
//! core library (Fase 3 Grupo 1).
//!
//! Exposure is explicit and fail-closed: plaintext
//! loopback (development), plaintext loopback behind a
//! TLS reverse proxy (`--behind-reverse-proxy`), or
//! native rustls TLS (`--tls-cert/--tls-key`, `tls`
//! feature). Anything beyond loopback requires an
//! operator auth token. Running this binary is not a
//! deployment decision: where/domain stays the
//! operator's explicit call (see `docs/SERVER.md` and
//! the prepared bundle in `deploy/`).

use nexora_shield_server::api::encode_base64;
use nexora_shield_server::config::{ProtectorSigningConfig, ServerConfig};
use nexora_shield_server::http::{bind_checked, serve, serve_reverse_proxy, TransportSecurity};
use nexora_shield_server::keys::os_random;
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
    // Secret minting helpers: print one fresh 256-bit
    // secret for the operator to place in the environment
    // file. Nothing is stored anywhere by this command.
    if args.first().map(String::as_str) == Some("gen-token")
        || args.first().map(String::as_str) == Some("gen-master-key")
    {
        let secret = os_random::<32>().map_err(|error| error.to_string())?;
        println!("{}", encode_base64(&secret));
        return Ok(());
    }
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
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut behind_reverse_proxy = false;
    let mut operator_token_env: Option<String> = None;
    let mut device_token_env: Option<String> = None;
    let mut require_auth = false;
    let mut key_master_env: Option<String> = None;
    let mut no_persistence = false;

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
            "--tls-cert" => {
                tls_cert = Some(PathBuf::from(value(index, "--tls-cert")?));
                index += 2;
            }
            "--tls-key" => {
                tls_key = Some(PathBuf::from(value(index, "--tls-key")?));
                index += 2;
            }
            "--behind-reverse-proxy" => {
                behind_reverse_proxy = true;
                index += 1;
            }
            "--operator-token-env" => {
                operator_token_env = Some(value(index, "--operator-token-env")?);
                index += 2;
            }
            "--device-token-env" => {
                device_token_env = Some(value(index, "--device-token-env")?);
                index += 2;
            }
            "--require-auth" => {
                require_auth = true;
                index += 1;
            }
            "--key-master-env" => {
                key_master_env = Some(value(index, "--key-master-env")?);
                index += 2;
            }
            "--no-persistence" => {
                no_persistence = true;
                index += 1;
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
    config.operator_token_env = operator_token_env;
    config.device_token_env = device_token_env;
    config.require_auth = require_auth;
    config.key_master_env = key_master_env;
    config.persistence = !no_persistence;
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
    let security = match (&tls_cert, &tls_key, behind_reverse_proxy) {
        (Some(_), Some(_), false) => TransportSecurity::NativeTls,
        (None, None, true) => TransportSecurity::ReverseProxy,
        (None, None, false) => TransportSecurity::PlainLoopback,
        (Some(_), Some(_), true) => {
            return Err(
                "--tls-cert/--tls-key and --behind-reverse-proxy are mutually exclusive: pick native TLS or a TLS reverse proxy"
                    .into(),
            )
        }
        _ => return Err("--tls-cert and --tls-key must be given together".into()),
    };
    #[cfg(not(feature = "tls"))]
    if security == TransportSecurity::NativeTls {
        return Err(
            "this binary was built without the `tls` feature: rebuild with `--features tls` for native TLS, or use --behind-reverse-proxy"
                .into(),
        );
    }
    let listener =
        bind_checked(bind, security, server.authenticator()).map_err(|error| error.to_string())?;
    let local = listener
        .local_addr()
        .map_err(|error| format!("bound address could not be read: {error}"))?;
    println!(
        "nexora-shield-server listening on {}://{local} ({})",
        if security == TransportSecurity::NativeTls {
            "https"
        } else {
            "http"
        },
        security.as_str()
    );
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
    println!(
        "auth: {} | key delivery: {} | persistence: {}",
        if server.authenticator().auth_required() {
            "bearer token required"
        } else {
            "NOT required (loopback development only)"
        },
        if server.keys().is_configured() {
            "configured"
        } else {
            "not configured (key endpoints answer 503 exactly)"
        },
        server.persistence_status()
    );
    let _worker = server.start_worker();
    match security {
        TransportSecurity::PlainLoopback => {
            serve(&listener, &server).map_err(|error| error.to_string())
        }
        TransportSecurity::ReverseProxy => {
            serve_reverse_proxy(&listener, &server).map_err(|error| error.to_string())
        }
        TransportSecurity::NativeTls => {
            #[cfg(feature = "tls")]
            {
                let tls_config = nexora_shield_server::http::load_tls_config(
                    tls_cert
                        .as_deref()
                        .unwrap_or_else(|| std::path::Path::new("")),
                    tls_key
                        .as_deref()
                        .unwrap_or_else(|| std::path::Path::new("")),
                )
                .map_err(|error| error.to_string())?;
                nexora_shield_server::http::serve_tls(&listener, &server, tls_config)
                    .map_err(|error| error.to_string())
            }
            #[cfg(not(feature = "tls"))]
            {
                Err("native TLS requires the `tls` feature".into())
            }
        }
    }
}

fn print_help() {
    println!(
        "USAGE:\n  nexora-shield-server --work-root <dir> [options]\n\n\
Options:\n\
  --bind <ip:port>              Bind address (default 127.0.0.1:8787;\n\
                                non-loopback requires native TLS)\n\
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
                                without it A1 records not-applied, never invented)\n\
  --tls-cert <file>             TLS certificate chain PEM (with --tls-key;\n\
                                native rustls TLS, needs the tls feature)\n\
  --tls-key <file>              TLS private key PEM\n\
  --behind-reverse-proxy        Plaintext loopback behind a TLS proxy\n\
  --operator-token-env <var>    Env var with operator bearer token(s)\n\
  --device-token-env <var>      Env var with device bearer token(s)\n\
  --require-auth                Refuse unauthenticated requests (implied\n\
                                when any token is configured)\n\
  --key-master-env <var>        Env var with base64 32-byte key-encryption\n\
                                key for server-delivered app keys\n\
  --no-persistence              In-memory only (default: atomic snapshot\n\
                                under <work-root>/state)\n\n\
Commands:\n\
  gen-token                     Print a fresh 256-bit auth token\n\
  gen-master-key                Print a fresh 256-bit key-encryption key\n\n\
Plaintext is loopback-only; beyond loopback requires TLS + operator token\n\
(docs/SERVER.md)."
    );
}
