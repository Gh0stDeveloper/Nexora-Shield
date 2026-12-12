//! Nexora Shield command-line entry point.

#![forbid(unsafe_code)]

mod client_cli;
mod data_cli;
mod integrity_cli;
mod phase_k_cli;

use client_cli::{print_client_help, run_client_catalog, run_client_validate};
use data_cli::{
    print_data_help, run_data_benchmark, run_data_inspect, run_data_protect, run_data_unprotect,
};
use integrity_cli::{
    print_integrity_help, run_integrity_create, run_integrity_inspect, run_integrity_verify,
};
use phase_k_cli::{
    print_phase_k_help, run_aab_inspect, run_aab_verify, run_aar_inspect, run_aar_verify,
    run_apks_inspect, run_apks_verify, run_bundletool_build_apks, run_bundletool_validate,
};

use nexora_shield_core::{
    apk_inspection_json, check_o1_eligibility, default_dex_layers, parse_user_profile, protect_apk,
    protect_integrated_apk, protect_production_apk_with_selection, protection_result_json,
    resolve_modules, DexSelectorPolicy, ModuleSelection, NativeLibrarySelection,
    ProductionBuildContext, ProductionControl, ProductionOverrides, ProfileBase, ProtectionProfile,
    ProtectionRequest, SigningCertSource, ValidationMode, CONFIG_SCHEMA_VERSION,
    GENERATED_KEYSTORE_PASSWORD_ENV, INPUT_SIGNATURE_WARNING,
};
use nexora_shield_dex::{
    CompatibilityAnalyzer, ControlFlowGraph, DexInput, DexParser, DexValidator, DexWriter,
    IrMethod, MetadataReducer, MultiDexSet, ReferenceGraph, RenameConfig, RenamePass, Selector,
    SelectorKind, TypeAnalyzer,
};
use nexora_shield_package::{inspect_apk, verify_apk_structure, AndroidTools, SigningConfig};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;

fn main() {
    if let Err(error) = run() {
        eprintln!("nexora-shield: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() {
        print_help();
        return Ok(());
    }

    let command = args.remove(0);
    match command.as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        "-V" | "--version" => {
            println!("nexora-shield {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "profiles" => {
            print_profiles();
            Ok(())
        }
        "inspect" => run_inspect(&args),
        "verify" => run_verify(&args),
        "protect" => run_protect(&args, false),
        "package-apk" => run_protect(&args, true),
        "aab-inspect" => run_aab_inspect(&args),
        "aab-verify" => run_aab_verify(&args),
        "aar-inspect" => run_aar_inspect(&args),
        "aar-verify" => run_aar_verify(&args),
        "apks-inspect" => run_apks_inspect(&args),
        "apks-verify" => run_apks_verify(&args),
        "bundletool-validate" => run_bundletool_validate(&args),
        "bundletool-build-apks" => run_bundletool_build_apks(&args),
        "phase-k-help" => {
            print_phase_k_help();
            Ok(())
        }
        "dex-inspect" => run_dex_inspect(&args),
        "dex-roundtrip" => run_dex_roundtrip(&args),
        "dex-rewrite" => run_dex_rewrite(&args),
        "dex-multidex-verify" => run_dex_multidex_verify(&args),
        "data-protect" => run_data_protect(&args),
        "data-unprotect" => run_data_unprotect(&args),
        "data-inspect" => run_data_inspect(&args),
        "data-benchmark" => run_data_benchmark(&args),
        "data-help" => {
            print_data_help();
            Ok(())
        }
        "integrity-create" => run_integrity_create(&args),
        "integrity-verify" => run_integrity_verify(&args),
        "integrity-inspect" => run_integrity_inspect(&args),
        "integrity-help" => {
            print_integrity_help();
            Ok(())
        }
        "client-catalog" => run_client_catalog(&args),
        "client-validate" => match run_client_validate(&args)? {
            0 => Ok(()),
            // Invalid selection: the result JSON is already on
            // stdout; exit 2 distinguishes it from a usage/IO
            // error (exit 1, message on stderr).
            code => std::process::exit(code),
        },
        "client-help" => {
            print_client_help();
            Ok(())
        }
        _ => Err(format!(
            "unknown command '{command}'. Run 'nexora-shield --help'."
        )),
    }
}

fn run_inspect(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|value| value == "--help" || value == "-h") {
        print_inspect_help();
        return Ok(());
    }

    let input = PathBuf::from(&args[0]);
    let json = args.iter().skip(1).any(|value| value == "--json");
    for option in args.iter().skip(1) {
        if option != "--json" {
            return Err(format!("unknown inspect option '{option}'"));
        }
    }

    let inspection = inspect_apk(&input).map_err(|error| error.to_string())?;
    if json {
        print!("{}", apk_inspection_json(&inspection));
    } else {
        print_inspection(&input, &inspection);
    }
    Ok(())
}

fn run_dex_inspect(args: &[String]) -> Result<(), String> {
    if args.len() != 1 || args.iter().any(|value| value == "--help" || value == "-h") {
        print_dex_inspect_help();
        return Ok(());
    }

    let path = PathBuf::from(&args[0]);
    let bytes = fs::read(&path).map_err(|error| error.to_string())?;
    let dex = DexParser::parse(&bytes).map_err(|error| error.to_string())?;
    let validation = DexValidator::validate(&dex).map_err(|error| error.to_string())?;
    let graph = ReferenceGraph::build(&dex);
    let compatibility = CompatibilityAnalyzer::analyze(&dex).map_err(|error| error.to_string())?;

    let mut cfg_blocks = 0_usize;
    let mut ir_blocks = 0_usize;
    let mut phi_nodes = 0_usize;
    for data in dex.class_data.values() {
        for method in data.methods().filter(|method| method.code_off != 0) {
            let code = dex
                .code_items
                .get(&method.code_off)
                .ok_or_else(|| format!("missing code_item at {}", method.code_off))?;
            cfg_blocks += ControlFlowGraph::build(code)
                .map_err(|error| error.to_string())?
                .blocks
                .len();
            let _ = TypeAnalyzer::analyze(&dex, method.method_idx)
                .map_err(|error| error.to_string())?;
            let ir = IrMethod::build(&dex, method.method_idx).map_err(|error| error.to_string())?;
            ir_blocks += ir.blocks.len();
            phi_nodes += ir
                .blocks
                .iter()
                .map(|block| block.phis.len())
                .sum::<usize>();
        }
    }

    println!("DEX: {}", path.display());
    println!("Version: {}", dex.header.version);
    println!("Classes: {}", validation.classes);
    println!("Methods: {}", validation.methods);
    println!("Fields: {}", dex.fields.len());
    println!("Code items: {}", validation.code_items);
    println!("Instructions: {}", validation.instructions);
    println!("CFG blocks: {cfg_blocks}");
    println!("IR blocks: {ir_blocks}");
    println!("SSA phi nodes: {phi_nodes}");
    println!("Reference graph nodes: {}", graph.nodes.len());
    println!("Reference graph edges: {}", graph.edges.len());
    println!("Reflection evidence: {}", compatibility.reflection_detected);
    println!("Native methods: {}", compatibility.native_methods.len());
    Ok(())
}

fn run_dex_roundtrip(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|value| value == "--help" || value == "-h") {
        print_dex_roundtrip_help();
        return Ok(());
    }

    let input = PathBuf::from(&args[0]);
    let mut output = None;
    let mut index = 1_usize;
    while index < args.len() {
        match args[index].as_str() {
            "-o" | "--output" => {
                output = Some(PathBuf::from(require_value(args, index, "--output")?));
                index += 2;
            }
            option => return Err(format!("unknown dex-roundtrip option '{option}'")),
        }
    }
    let output = output.ok_or_else(|| "dex-roundtrip requires --output <file.dex>".to_owned())?;

    let bytes = fs::read(&input).map_err(|error| error.to_string())?;
    let dex = DexParser::parse(&bytes).map_err(|error| error.to_string())?;
    let _ = DexValidator::validate(&dex).map_err(|error| error.to_string())?;
    let rewritten = DexWriter::round_trip(&dex).map_err(|error| error.to_string())?;
    fs::write(&output, &rewritten).map_err(|error| error.to_string())?;
    let reparsed = DexParser::parse(&rewritten).map_err(|error| error.to_string())?;
    let _ = DexValidator::validate(&reparsed).map_err(|error| error.to_string())?;

    println!("DEX round-trip: OK");
    println!("Input: {}", input.display());
    println!("Output: {}", output.display());
    println!("Byte-stable: {}", bytes == rewritten);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_dex_rewrite(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|value| value == "--help" || value == "-h") {
        print_dex_rewrite_help();
        return Ok(());
    }

    let input = PathBuf::from(&args[0]);
    let mut output = None;
    let mut rename = false;
    let mut strip_metadata = false;
    let mut seed = RenameConfig::default().seed;
    let mut selectors = Vec::new();
    let mut index = 1_usize;

    while index < args.len() {
        match args[index].as_str() {
            "-o" | "--output" => {
                output = Some(PathBuf::from(require_value(args, index, "--output")?));
                index += 2;
            }
            "--rename" => {
                rename = true;
                index += 1;
            }
            "--strip-metadata" => {
                strip_metadata = true;
                index += 1;
            }
            "--seed" => {
                seed = parse_u64(require_value(args, index, "--seed")?, "--seed")?;
                index += 2;
            }
            "--class" => {
                let pattern = require_value(args, index, "--class")?;
                selectors.push(
                    Selector::new(SelectorKind::Class, pattern, None)
                        .map_err(|error| error.to_string())?,
                );
                index += 2;
            }
            "--method" => {
                let value = require_value(args, index, "--method")?;
                let (class_pattern, member_pattern) = split_member_selector(value, "--method")?;
                selectors.push(
                    Selector::new(
                        SelectorKind::Method,
                        class_pattern,
                        Some(member_pattern.to_owned()),
                    )
                    .map_err(|error| error.to_string())?,
                );
                index += 2;
            }
            "--field" => {
                let value = require_value(args, index, "--field")?;
                let (class_pattern, member_pattern) = split_member_selector(value, "--field")?;
                selectors.push(
                    Selector::new(
                        SelectorKind::Field,
                        class_pattern,
                        Some(member_pattern.to_owned()),
                    )
                    .map_err(|error| error.to_string())?,
                );
                index += 2;
            }
            option => return Err(format!("unknown dex-rewrite option '{option}'")),
        }
    }

    if !rename && !strip_metadata {
        return Err("dex-rewrite requires --rename and/or --strip-metadata".into());
    }
    let output = output.ok_or_else(|| "dex-rewrite requires --output <file.dex>".to_owned())?;

    let bytes = fs::read(&input).map_err(|error| error.to_string())?;
    let mut dex = DexParser::parse(&bytes).map_err(|error| error.to_string())?;
    let _ = DexValidator::validate(&dex).map_err(|error| error.to_string())?;
    let mut current = bytes;
    let mut renamed = 0_usize;

    if rename {
        let result = RenamePass::apply(
            &dex,
            &RenameConfig {
                selectors,
                seed,
                ..RenameConfig::default()
            },
        )
        .map_err(|error| error.to_string())?;
        renamed = result.report.records.len();
        current = result.bytes;
        dex = DexParser::parse(&current).map_err(|error| error.to_string())?;
    }

    let mut source_files_removed = 0_usize;
    let mut debug_info_detached = 0_usize;
    if strip_metadata {
        let (rewritten, report) =
            MetadataReducer::strip_debug_metadata(&dex).map_err(|error| error.to_string())?;
        current = rewritten;
        source_files_removed = report.source_files_removed;
        debug_info_detached = report.debug_info_detached;
    }

    let final_dex = DexParser::parse(&current).map_err(|error| error.to_string())?;
    let _ = DexValidator::validate(&final_dex).map_err(|error| error.to_string())?;
    fs::write(&output, current).map_err(|error| error.to_string())?;

    println!("DEX rewrite: OK");
    println!("Renamed string slots: {renamed}");
    println!("Source-file metadata removed: {source_files_removed}");
    println!("Debug-info links detached: {debug_info_detached}");
    println!("Output: {}", output.display());
    Ok(())
}

fn run_dex_multidex_verify(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|value| value == "--help" || value == "-h") {
        print_dex_multidex_help();
        return Ok(());
    }

    let mut inputs = Vec::with_capacity(args.len());
    for value in args {
        let path = PathBuf::from(value);
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("invalid DEX filename '{}'", path.display()))?
            .to_owned();
        let bytes = fs::read(&path).map_err(|error| error.to_string())?;
        inputs.push(DexInput { name, bytes });
    }

    let set = MultiDexSet::parse(inputs).map_err(|error| error.to_string())?;
    println!("Multidex set: OK");
    println!("DEX files: {}", set.units.len());
    for unit in set.units {
        println!(
            "  {}: classes={} methods={} strings={}",
            unit.name,
            unit.dex.classes.len(),
            unit.dex.methods.len(),
            unit.dex.strings.len()
        );
    }
    Ok(())
}

fn run_verify(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|value| value == "--help" || value == "-h") {
        print_verify_help();
        return Ok(());
    }

    let input = PathBuf::from(&args[0]);
    let mut signature = false;
    let mut apksigner = None;
    let mut zipalign = None;
    let mut min_sdk = 24_u32;
    let mut index = 1_usize;

    while index < args.len() {
        match args[index].as_str() {
            "--signature" => {
                signature = true;
                index += 1;
            }
            "--apksigner" => {
                apksigner = Some(PathBuf::from(require_value(args, index, "--apksigner")?));
                index += 2;
            }
            "--zipalign" => {
                zipalign = Some(PathBuf::from(require_value(args, index, "--zipalign")?));
                index += 2;
            }
            "--min-sdk" => {
                min_sdk = parse_u32(require_value(args, index, "--min-sdk")?, "--min-sdk")?;
                index += 2;
            }
            option => return Err(format!("unknown verify option '{option}'")),
        }
    }

    let inspection = verify_apk_structure(&input).map_err(|error| error.to_string())?;
    println!(
        "APK structure: OK | entries={} | dex={} | sha256={}",
        inspection.entry_count,
        inspection.dex_files.len(),
        inspection.sha256
    );

    if signature {
        let tools = AndroidTools::discover(zipalign.as_deref(), apksigner.as_deref())
            .map_err(|error| error.to_string())?;
        let details = tools
            .verify_signature(&input, min_sdk)
            .map_err(|error| error.to_string())?;
        println!("APK signature: OK");
        if !details.trim().is_empty() {
            println!("{details}");
        }
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_protect(args: &[String], phase_a_only: bool) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|value| value == "--help" || value == "-h") {
        print_protect_help();
        return Ok(());
    }

    let input = PathBuf::from(&args[0]);
    let mut output = None;
    let mut profile = ProtectionProfile::Hardened;
    let mut profile_explicit = false;
    let mut profile_file = None;
    let mut align = true;
    let mut allow_unsigned = false;
    let mut overwrite = false;
    let mut zipalign = None;
    let mut apksigner = None;
    let mut keystore = None;
    let mut signing_cert_spec = None;
    let mut alias = None;
    let mut ks_pass_env = None;
    let mut key_pass_env = None;
    let mut min_sdk = 24_u32;
    let mut public_report = None;
    let mut private_report = None;
    let mut client_result = None;
    let mut plan_only = false;
    let mut integrated_config = None;
    let mut overrides = ProductionOverrides::default();
    let mut dex_selectors = DexSelectorPolicy::default();
    let mut native_selection: Option<NativeLibrarySelection> = None;
    let mut index = 1_usize;

    while index < args.len() {
        match args[index].as_str() {
            "-o" | "--output" => {
                output = Some(PathBuf::from(require_value(args, index, "--output")?));
                index += 2;
            }
            "--profile" => {
                let value = require_value(args, index, "--profile")?;
                profile = ProtectionProfile::from_str(value)
                    .map_err(|error| format!("{error}: '{value}'"))?;
                profile_explicit = true;
                index += 2;
            }
            "--profile-file" => {
                if profile_file.is_some() {
                    return Err("duplicate --profile-file".into());
                }
                profile_file = Some(PathBuf::from(require_value(args, index, "--profile-file")?));
                index += 2;
            }
            "--no-align" => {
                align = false;
                index += 1;
            }
            "--unsigned" => {
                allow_unsigned = true;
                index += 1;
            }
            "--plan-only" => {
                plan_only = true;
                index += 1;
            }
            "--engine-config" => {
                if integrated_config.is_some() {
                    return Err("duplicate --engine-config".into());
                }
                integrated_config = Some(PathBuf::from(require_value(
                    args,
                    index,
                    "--engine-config",
                )?));
                index += 2;
            }
            "--enable-control" | "--disable-control" => {
                let enable = args[index] == "--enable-control";
                let name = require_value(args, index, args[index].as_str())?;
                let control =
                    ProductionControl::from_str(name).map_err(|error| error.to_string())?;
                overrides
                    .set(control, enable)
                    .map_err(|error| error.to_string())?;
                index += 2;
            }
            "--class" | "--method" | "--field" | "--exclude-class" | "--exclude-method"
            | "--exclude-field" => {
                let option = args[index].as_str();
                let value = require_value(args, index, option)?;
                let excluded = option.starts_with("--exclude-");
                let kind = if option.ends_with("class") {
                    SelectorKind::Class
                } else if option.ends_with("method") {
                    SelectorKind::Method
                } else {
                    SelectorKind::Field
                };
                let selector = match kind {
                    SelectorKind::Class => Selector::new(kind, value, None),
                    SelectorKind::Method | SelectorKind::Field => {
                        let (class, member) = split_member_selector(value, option)?;
                        Selector::new(kind, class, Some(member.to_owned()))
                    }
                    SelectorKind::Any | SelectorKind::PackagePrefix => unreachable!(),
                }
                .map_err(|error| error.to_string())?;
                if excluded {
                    dex_selectors.add_exclude(selector)
                } else {
                    dex_selectors.add_include(selector)
                }
                .map_err(|error| error.to_string())?;
                index += 2;
            }
            "--exclude-native-lib" | "--protect-native-lib" => {
                let option = args[index].as_str();
                let value = require_value(args, index, option)?;
                let (entry, abi) = parse_native_lib_entry(value, option)?;
                native_selection
                    .get_or_insert_with(NativeLibrarySelection::new)
                    .set(&entry, &abi, option == "--protect-native-lib");
                index += 2;
            }
            "--force" => {
                overwrite = true;
                index += 1;
            }
            "--zipalign" => {
                zipalign = Some(PathBuf::from(require_value(args, index, "--zipalign")?));
                index += 2;
            }
            "--apksigner" => {
                apksigner = Some(PathBuf::from(require_value(args, index, "--apksigner")?));
                index += 2;
            }
            "--keystore" => {
                keystore = Some(PathBuf::from(require_value(args, index, "--keystore")?));
                index += 2;
            }
            "--signing-cert" => {
                if signing_cert_spec.is_some() {
                    return Err("duplicate --signing-cert".into());
                }
                signing_cert_spec = Some(require_value(args, index, "--signing-cert")?.to_owned());
                index += 2;
            }
            "--alias" => {
                alias = Some(require_value(args, index, "--alias")?.to_owned());
                index += 2;
            }
            "--ks-pass-env" => {
                ks_pass_env = Some(require_value(args, index, "--ks-pass-env")?.to_owned());
                index += 2;
            }
            "--key-pass-env" => {
                key_pass_env = Some(require_value(args, index, "--key-pass-env")?.to_owned());
                index += 2;
            }
            "--min-sdk" => {
                min_sdk = parse_u32(require_value(args, index, "--min-sdk")?, "--min-sdk")?;
                index += 2;
            }
            "--public-report" => {
                public_report = Some(PathBuf::from(require_value(
                    args,
                    index,
                    "--public-report",
                )?));
                index += 2;
            }
            "--private-report" => {
                private_report = Some(PathBuf::from(require_value(
                    args,
                    index,
                    "--private-report",
                )?));
                index += 2;
            }
            "--client-result" => {
                if client_result.is_some() {
                    return Err("duplicate --client-result".into());
                }
                client_result = Some(PathBuf::from(require_value(
                    args,
                    index,
                    "--client-result",
                )?));
                index += 2;
            }
            option => return Err(format!("unknown protect option '{option}'")),
        }
    }

    // Round 8 user profile file (UNIVERSAL-PLAN.md §R5). `--profile` keeps
    // its stable named-profile contract and is NOT overloaded to accept a
    // path: a file could legitimately be named "hardened", and overloading
    // would make the error messages ambiguous. The file resolves to the
    // named base plus control overrides the production lane already
    // accepts, so no production code changes here.
    if let Some(path) = profile_file {
        if profile_explicit {
            return Err("--profile-file cannot be combined with --profile".into());
        }
        if overrides != ProductionOverrides::default() {
            return Err(
                "--profile-file cannot be combined with --enable-control/--disable-control".into(),
            );
        }
        if integrated_config.is_some() {
            return Err("--profile-file cannot be combined with --engine-config".into());
        }
        if phase_a_only {
            return Err("--profile-file cannot be used with package-apk".into());
        }
        let text = if path.as_os_str() == "-" {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|error| error.to_string())?;
            text
        } else {
            fs::read_to_string(&path).map_err(|error| error.to_string())?
        };
        let user_profile = parse_user_profile(&text).map_err(|error| error.to_string())?;
        let resolved = user_profile.resolve().map_err(|error| error.to_string())?;
        let (carrier, file_overrides) = resolved.production_inputs();
        // Round 8, R5: the DEX layer toggles travel on the selector
        // policy the production lane already carries, so the transform
        // runs exactly the layers the profile asked for and records
        // the exact reason for any layer it skipped.
        //
        // Round 11 Fase 1, Grupo 1 (O1/O2): the layers follow the
        // resolved module selection — O1 drives the string layer
        // (see `ResolvedUserProfile::dex_layers`) — and the
        // selection itself travels on the policy too, so the
        // orchestrator can derive the honest application record
        // from it. The printed values are the effective layers
        // (after module gating), not the raw profile toggles.
        let (rename, control_flow, strings) = resolved.dex_layers();
        dex_selectors.set_dex_layers(rename, control_flow);
        dex_selectors.set_strings(strings);
        dex_selectors.set_modules(resolved.modules.clone());
        println!("User profile file: {}", path.display());
        println!("Base profile: {}", resolved.base);
        println!("DEX rename: {rename}");
        println!("DEX control-flow: {control_flow}");
        println!("DEX strings: {strings}");
        profile = carrier;
        overrides = file_overrides;
    } else {
        // Round 11 Fase E, tarea 1 (PLAN §7.1/§8.4): built-in
        // profiles carry the same DEX-layer defaults as profile
        // files — Maximum full, Hardened safe-rename-only,
        // Standard/Custom off — instead of the always-on layers the
        // selector policy defaults to. A Hardened user opts into
        // the full obfuscation with a profile file
        // (`control-flow: true`).
        //
        // Round 11 Fase 1, Grupo 1 (O1/O2): the built-in profile
        // resolves its preset modules, and the DEX layers follow
        // them exactly like the profile-file path (O1 drives the
        // string layer); the selection travels on the policy so
        // the orchestrator can derive the honest application
        // record from it.
        let base = match profile {
            ProtectionProfile::Standard => ProfileBase::Standard,
            ProtectionProfile::Hardened => ProfileBase::Hardened,
            ProtectionProfile::Maximum => ProfileBase::Maximum,
        };
        let modules = resolve_modules(base, &ModuleSelection::default(), ValidationMode::Local)
            .map_err(|error| error.to_string())?;
        let (rename, control_flow) = default_dex_layers(profile);
        let (rename, control_flow, strings) = modules.dex_layers(rename, control_flow);
        dex_selectors.set_dex_layers(rename, control_flow);
        dex_selectors.set_strings(strings);
        dex_selectors.set_modules(modules);
    }

    let output = output.ok_or_else(|| "protect requires --output <apk>".to_owned())?;

    if allow_unsigned && keystore.is_some() {
        return Err("--unsigned cannot be combined with --keystore".into());
    }

    let signing = if let Some(keystore) = keystore {
        let key_alias = alias.ok_or_else(|| "--keystore requires --alias".to_owned())?;
        let keystore_password_env =
            ks_pass_env.ok_or_else(|| "--keystore requires --ks-pass-env".to_owned())?;
        let key_password_env = key_pass_env.or_else(|| Some(keystore_password_env.clone()));

        Some(SigningConfig {
            keystore,
            key_alias,
            keystore_password_env,
            key_password_env,
            min_sdk,
            // No v1 (JAR) signature in the production lane: minSdk >= 24
            // is required and v2 covers every device the APK can install
            // on, while v1 would create META-INF/MANIFEST.MF + .SF +
            // .RSA entries that the evidence check rejects as stale
            // signature entries (it cannot tell a fresh v1 signature
            // from a stale pre-protection one, and v1 does not cover
            // the whole APK the way v2/v3 do).
            v1: false,
            v2: true,
            v3: true,
        })
    } else {
        if alias.is_some() || ks_pass_env.is_some() || key_pass_env.is_some() {
            return Err("signing options require --keystore".into());
        }
        None
    };

    // Round 10 phase A — `--signing-cert` (three sources, §3.4).
    // Parsed here, after `--output` is known (the `generate` source
    // derives its default keystore path from it), and validated
    // fail-fast before any work starts; the executor re-checks the
    // same combinations from its own material. No password is ever
    // read or printed: the generated keystore's password lives only
    // in the named environment variable.
    let signing_cert = match signing_cert_spec {
        Some(spec) => {
            let source =
                SigningCertSource::parse(&spec, &output).map_err(|error| error.to_string())?;
            match &source {
                SigningCertSource::UserKeystore => {
                    if signing.is_none() {
                        return Err(
                            "--signing-cert keystore requires --keystore (the certificate is exported from the signing keystore)".into(),
                        );
                    }
                }
                SigningCertSource::Play(_) => {
                    if signing.is_some() {
                        return Err(
                            "--signing-cert play: cannot be combined with --keystore: the protector would sign with the upload key while the content binds to the Play signing certificate (which the protector does not hold) — run unsigned and let Play sign after upload, or bind to the upload keystore with --signing-cert keystore".into(),
                        );
                    }
                }
                SigningCertSource::Generate { .. } => {
                    if signing.is_some() {
                        return Err(
                            "--signing-cert generate cannot be combined with --keystore: the protector generates the signing keystore for this run".into(),
                        );
                    }
                    if allow_unsigned {
                        return Err(
                            "--signing-cert generate cannot be combined with --unsigned: the generated keystore signs the output".into(),
                        );
                    }
                    if std::env::var_os(GENERATED_KEYSTORE_PASSWORD_ENV).is_none() {
                        return Err(format!(
                            "--signing-cert generate requires the {GENERATED_KEYSTORE_PASSWORD_ENV} environment variable to be set (the generated keystore password; never pass it on the command line)"
                        ));
                    }
                }
            }
            Some(source)
        }
        None => None,
    };

    let request = ProtectionRequest {
        input,
        output,
        profile,
        align,
        allow_unsigned,
        overwrite,
        signing,
        signing_cert,
        zipalign,
        apksigner,
        public_report,
        private_report,
        native_library_selection: native_selection,
    };

    // Fase 2 Grupo 3: the client-readable result is derived
    // from the production run's honest application record, so
    // only the production lane can emit it. The legacy
    // packaging lane, plan-only and the integrated engine
    // produce no such record; asking there is refused instead
    // of emitting a result that would have to guess.
    if client_result.is_some() && (phase_a_only || plan_only || integrated_config.is_some()) {
        return Err(
            "--client-result requires the production protect lane (not package-apk, --plan-only or --engine-config)"
                .into(),
        );
    }

    if let Some(configuration) = integrated_config {
        if phase_a_only
            || plan_only
            || overrides != ProductionOverrides::default()
            || !dex_selectors.is_empty()
            || request.native_library_selection.is_some()
        {
            return Err("--engine-config cannot be combined with legacy packaging, plan-only or separate control/selector/native-library overrides".into());
        }
        let result = protect_integrated_apk(&request, &configuration).map_err(|e| e.to_string())?;
        println!("O.1 integrated experimental protection; production_protected=false");
        println!("Output SHA-256: {}", result.output_sha256);
        println!("Evidence SHA-256: {}", result.evidence_sha256);
        println!(
            "Protected strings/constants/resources/VM: {}/{}/{}/{}",
            result.protected_strings,
            result.protected_constants,
            result.protected_resources,
            result.virtualized_methods
        );
        return Ok(());
    }

    if plan_only && phase_a_only {
        return Err("package-apk does not support --plan-only; use protect --plan-only".into());
    }
    if phase_a_only && (overrides != ProductionOverrides::default() || !dex_selectors.is_empty()) {
        return Err(
            "package-apk cannot accept production protection or DEX selector options".into(),
        );
    }

    if plan_only {
        let context =
            ProductionBuildContext::prepare_with_selection(&request, &overrides, &dex_selectors)
                .map_err(|error| error.to_string())?;
        let dex = context.inspect_dex().map_err(|error| error.to_string())?;
        println!("Phase O.1 production plan: READ-ONLY, NOT PROTECTED");
        println!("Input SHA-256: {}", dex.inspected_input_sha256);
        println!("Profile: {}", context.profile());
        for control in [
            ProductionControl::DataProtection,
            ProductionControl::NativeShield,
            ProductionControl::VmShield,
            ProductionControl::Diversity,
            ProductionControl::IntegrityGraph,
            ProductionControl::RaspRuntime,
            ProductionControl::Attestation,
        ] {
            println!(
                "Effective control {}: {}",
                control.as_str(),
                context.policy().enabled(control)
            );
        }
        println!("DEX units: {}", dex.units.len());
        println!("Total decoded DEX bytes: {}", dex.total_decoded_bytes);
        // Round 10 phase A — certificate binding, plan-only: no
        // resolution happens here (no keytool/apksigner runs), so the
        // plan states the chosen source, or the default with its
        // explicit warning. The production run resolves the source
        // and records the binding in its evidence.
        match &request.signing_cert {
            Some(source) => println!(
                "Signing certificate source: {} (resolved at run time; see evidence)",
                source.label()
            ),
            None => println!(
                "Signing certificate source: input-apk-signature (default) — WARNING: {INPUT_SIGNATURE_WARNING}"
            ),
        }
        println!(
            "Cross-DEX reflection risk: {}",
            dex.cross_dex_reflection_risk
        );
        for unit in &dex.units {
            println!(
                "  {}: classes={}, methods={}, fields={}, selected={}/{}/{}, reflection={}, native={}, protected-names={}",
                unit.name, unit.class_count, unit.method_count, unit.field_count,
                unit.selected_classes, unit.selected_methods, unit.selected_fields,
                unit.reflection_detected, unit.native_method_count, unit.protected_string_count
            );
        }
        for stage in context.stages() {
            // The plan prints the frozen stage graph exactly as the
            // production context built it: no stage has run in this
            // read-only preflight, so nothing may be shown as
            // production-integrated. A stage becomes
            // ProductionIntegrated only on verified evidence at the
            // execution boundary (promote_executor_stage /
            // promote_inspect_configure); claiming integration here
            // would state that a protection ran when it did not.
            println!(
                "Stage {}: {:?}, {:?}",
                stage.stage.as_str(),
                stage.requirement,
                stage.integration
            );
        }
        // Readiness is the input-eligibility gate for the O1 lane
        // (the same gate the run applies) plus attestation, which has
        // an executor but needs a provider configured for the run;
        // plan-only cannot attach one, so an attestation selection
        // means "not ready" here. It is NOT a claim that the stages
        // above ran: the registered executor verifies each Required
        // stage on evidence during a production run, and the frozen
        // graph above reports how many are still unverified in this
        // read-only plan.
        let eligibility = check_o1_eligibility(&request.input, &dex, context.policy());
        let attestation_selected = context.policy().enabled(ProductionControl::Attestation);
        let ready = eligibility.is_ok() && !attestation_selected;
        println!("Production ready: {ready}");
        let missing = context.required_unintegrated();
        if missing.is_empty() {
            println!("Required stages not integrated: 0");
        } else {
            println!(
                "Required stages not integrated: {} ({})",
                missing.len(),
                missing
                    .iter()
                    .map(|stage| stage.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if !ready {
            match &eligibility {
                Err(error) => println!("Not ready: {error}"),
                Ok(()) => println!("Not ready: attestation is selected but no attestation provider is configured for this run"),
            }
        }
        println!("No APK, signing data or build reports were created.");
        return Ok(());
    }

    if phase_a_only {
        let result = protect_apk(&request).map_err(|error| error.to_string())?;
        println!("Nexora Shield Phase A packaging ONLY — NOT FULL PROTECTION");
        println!("Build ID: {}", result.plan.build_id);
        println!("Output: {}", result.plan.output.display());
        println!("SHA-256: {}", result.output_inspection.sha256);
        println!("DEX files: {}", result.output_inspection.dex_files.len());
        println!("Aligned: {}", result.aligned);
        println!("Signed: {}", result.signed);
        println!(
            "Removed stale signature entries: {}",
            result.normalization.stripped_signature_entries.len()
        );
        return Ok(());
    }
    // Production lane. The receipt is printed only from verified
    // production evidence: `production_protected == true` for the final
    // artifact hash. An Ok without it is an internal error, not a success
    // (core already rejects that contradiction; this is defence in depth).
    // package-apk keeps its own honest packaging-only receipt above; this
    // arm never prints it.
    let evidence = protect_production_apk_with_selection(&request, &overrides, &dex_selectors)
        .map_err(|error| error.to_string())?;
    if !evidence.production_protected {
        return Err(
            "production executor returned success without verified protection evidence".into(),
        );
    }
    // Fase 2 Grupo 3: the client-readable result, derived
    // from the resolved selection this run executed and the
    // honest application record the evidence carries (the
    // same record guard.v1 was written from). With
    // `--client-result -` stdout carries only the JSON, for
    // scripting; with a file, the receipt below stays and the
    // file is written after it. The APK is already published
    // at this point, so a write failure says so instead of
    // implying the protection failed.
    if let Some(path) = &client_result {
        let json = protection_result_json(dex_selectors.modules(), &evidence.module_application);
        if path.as_os_str() == "-" {
            print!("{json}");
            return Ok(());
        }
        fs::write(path, json).map_err(|error| {
            format!(
                "protected APK published, but writing --client-result {} failed: {error}",
                path.display()
            )
        })?;
        println!("Client result: {}", path.display());
    }
    println!("Nexora Shield production protection: OK — production_protected=true");
    println!("Output SHA-256: {}", evidence.output_sha256);
    println!("Input SHA-256: {}", evidence.input_sha256);
    println!(
        "Stages integrated: {}/{}",
        evidence
            .stages
            .iter()
            .filter(|stage| stage.integration == "production-integrated")
            .count(),
        evidence.stages.len()
    );
    // Round 10 phase A — the data-protection stage detail carries the
    // requested-vs-applied encryption record (format, certificate
    // source, fingerprint, constants source); print it when the stage
    // ran so the receipt says what was actually encrypted and bound.
    for stage in &evidence.stages {
        if stage.stage == "data-protection" && !stage.detail.is_empty() {
            println!("Data protection: {}", stage.detail);
        }
    }
    Ok(())
}

fn require_value<'a>(args: &'a [String], index: usize, option: &str) -> Result<&'a str, String> {
    args.get(index + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("{option} requires a value"))
}

fn parse_u32(value: &str, option: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .map_err(|_| format!("{option} expects an unsigned integer, got '{value}'"))
}

fn parse_u64(value: &str, option: &str) -> Result<u64, String> {
    let parsed = value
        .strip_prefix("0x")
        .map_or_else(|| value.parse::<u64>(), |hex| u64::from_str_radix(hex, 16));
    parsed.map_err(|_| format!("{option} expects an unsigned integer, got '{value}'"))
}

fn split_member_selector<'a>(value: &'a str, option: &str) -> Result<(&'a str, &'a str), String> {
    let (class_pattern, member_pattern) = value
        .split_once('#')
        .ok_or_else(|| format!("{option} expects <class-glob>#<member-glob>"))?;
    if class_pattern.is_empty() || member_pattern.is_empty() {
        return Err(format!(
            "{option} expects non-empty class and member patterns"
        ));
    }
    Ok((class_pattern, member_pattern))
}

fn print_inspection(path: &Path, inspection: &nexora_shield_package::ApkInspection) {
    println!("APK: {}", path.display());
    println!("SHA-256: {}", inspection.sha256);
    println!("Size: {} bytes", inspection.file_size);
    println!("Entries: {}", inspection.entry_count);
    println!(
        "Manifest: {} | method={} | size={} bytes",
        inspection.manifest.format.as_str(),
        inspection.manifest.compression_method,
        inspection.manifest.uncompressed_size
    );
    println!("DEX files: {}", inspection.dex_files.len());
    for dex in &inspection.dex_files {
        println!(
            "  {} (index {}, {} bytes)",
            dex.name, dex.index, dex.uncompressed_size
        );
    }
    println!(
        "DEX sequence contiguous: {}",
        inspection.dex_sequence_contiguous
    );
    println!(
        "Legacy signature entries: {}",
        inspection.legacy_signature_entries.len()
    );
}

fn print_profiles() {
    for profile in [
        ProtectionProfile::Standard,
        ProtectionProfile::Hardened,
        ProtectionProfile::Maximum,
    ] {
        println!("{profile}");
    }
}

fn print_help() {
    println!(
        "Nexora Shield {}\n\n\
Android application protection and RASP platform.\n\n\
USAGE:\n  nexora-shield <COMMAND> [OPTIONS]\n\n\
COMMANDS:\n\
  protect      Production protection (fails closed until all required controls exist)\n\
  package-apk  Legacy Phase A normalization, alignment and signing ONLY\n\
  inspect      Inspect APK structure, manifest and multi-DEX layout\n\
  verify           Verify APK structure and optionally Android signatures\n\
  data-protect     Protect one string/constant/resource/generic data item\n\
  data-unprotect   Authenticate and decrypt a protected data item\n\
  data-inspect     Inspect non-secret protected-container metadata\n\
  data-benchmark   Measure plaintext exposure and protected-size overhead\n\
  data-help        Show Phase C data-protection commands\n\
  integrity-create Build Phase D integrity manifest\n\
  integrity-verify Verify full/distributed integrity evidence\n\
  integrity-inspect Validate and inspect an integrity manifest\n\
  integrity-help   Show Phase D integrity commands\n\
  client-catalog   Emit the client catalog JSON (modules, presets, responses, modes, rules)\n\
  client-validate  Validate a selection request JSON (exit 0 valid, 2 invalid)\n\
  client-help      Show client-contract commands\n\
  profiles         List stable protection profiles\n\n\
OPTIONS:\n\
  -h, --help       Print help\n\
  -V, --version    Print version\n\n\
Configuration schema: {}",
        env!("CARGO_PKG_VERSION"),
        CONFIG_SCHEMA_VERSION
    );
}

fn print_inspect_help() {
    println!(
        "USAGE:\n  nexora-shield inspect <app.apk> [--json]\n\n\
Inspects the ZIP structure, AndroidManifest.xml metadata, classes*.dex layout and stale v1 signature entries."
    );
}

fn print_verify_help() {
    println!(
        "USAGE:\n  nexora-shield verify <app.apk> [OPTIONS]\n\n\
OPTIONS:\n\
  --signature           Verify signing schemes using official apksigner\n\
  --apksigner <path>    Explicit apksigner path\n\
  --zipalign <path>     Explicit zipalign path used during SDK tool discovery\n\
  --min-sdk <api>       Minimum SDK passed to apksigner (default: 24)"
    );
}

fn print_protect_help() {
    println!(
        "USAGE:\n  nexora-shield protect <input.apk> --output <output.apk> [OPTIONS]\n\n\
Production protection fails closed while O.1 is unfinished. Use --plan-only for\n\
read-only inspection. package-apk is legacy Phase A packaging ONLY.\n\
Signing and alignment are required unless disabled explicitly.\n\n\
OPTIONS:\n\
  --engine-config <file>      Execute the integrated experimental O.1 engine\n\
  -o, --output <apk>          Output APK\n\
  --profile <name>            standard|hardened|maximum (default: hardened)\n\
  --profile-file <path>       Read a user profile YAML file (use - for stdin); cannot be combined with --profile, --enable-control, --disable-control or --engine-config\n\
  --keystore <file>           Signing keystore\n\
  --alias <name>              Signing key alias\n\
  --ks-pass-env <name>        Environment variable containing keystore password\n\
  --key-pass-env <name>       Environment variable containing key password\n\
  --signing-cert <spec>       Certificate the encrypted packing binds to: play:<pem>|play:<sha256-fingerprint>, keystore, or generate[:<path>] (default: input APK signature; see --help note below)\n\
  --min-sdk <api>             Minimum SDK for signing (default: 24)\n\
  --zipalign <path>           Explicit official zipalign path\n\
  --apksigner <path>          Explicit official apksigner path\n\
  --no-align                  Skip zipalign explicitly\n\
  --unsigned                  Explicitly allow an unsigned output\n\
  --force                     Replace an existing output transactionally\n\
  --plan-only                 Read-only O.1 DEX preflight; does NOT protect or write output\n\
  --enable-control <name>     Require an optional production control (repeatable)\n\
  --disable-control <name>    Refuse a control; required controls cannot be disabled\n\
  --class <dex-glob>          Include matching defined classes (DEX descriptors)\n\
  --method <class#member>     Include matching defined methods\n\
  --field <class#member>      Include matching defined fields\n\
  --exclude-class <glob>     Exclude matching classes\n\
  --exclude-method <c#m>     Exclude matching methods\n\
  --exclude-field <c#f>      Exclude matching fields\n\
  --exclude-native-lib <lib/<abi>/<file>.so>  Leave this native library unencrypted (repeatable; Hardened/Maximum)\n\
  --protect-native-lib <lib/<abi>/<file>.so>  Encrypt this native library (repeatable; Hardened/Maximum)\n\
  --public-report <file>      Write non-sensitive JSON report\n\
  --private-report <file>     Write private build JSON report\n\
  --client-result <file|->    Write the client-readable protection result JSON (preset, requested selection, applied/not-applied with reasons, warnings); '-' prints only the JSON to stdout"
    );
}

fn print_dex_inspect_help() {
    println!(
        "USAGE:\n  nexora-shield dex-inspect <classes.dex>\n\n\
Parses and validates DEX tables/code, then builds CFG, type analysis, SSA IR, reference graph and compatibility analysis."
    );
}

fn print_dex_roundtrip_help() {
    println!(
        "USAGE:\n  nexora-shield dex-roundtrip <classes.dex> --output <out.dex>\n\n\
Runs the Phase B writer without semantic transforms and validates the result."
    );
}

fn print_dex_rewrite_help() {
    println!(
        "USAGE:\n  nexora-shield dex-rewrite <classes.dex> --output <out.dex> [OPTIONS]\n\n\
OPTIONS:\n\
  --rename                       Enable compatibility-aware fixed-layout renaming\n\
  --strip-metadata               Remove source-file links and detach debug-info data\n\
  --seed <u64|0xhex>             Deterministic rename seed\n\
  --class <class-glob>           Restrict class renames\n\
  --method <class#member>        Restrict method renames\n\
  --field <class#member>         Restrict field renames"
    );
}

/// Parse one `--exclude-native-lib` / `--protect-native-lib`
/// value into its `(entry, ABI)` pair (round 11 Fase B task 2).
/// The value must be the full APK entry name
/// `lib/<abi>/<file>.so`; the ABI segment is carried alongside so
/// a decision can never silently apply across ABIs (B1 selection
/// contract). A malformed value refuses here, before any work;
/// a well-formed value naming a library outside the input
/// inventory refuses fail-closed later in the executor plan.
#[allow(clippy::case_sensitive_file_extension_comparisons)] // APK entry names are case-sensitive; a ".SO" value fails inventory validation downstream.
fn parse_native_lib_entry(value: &str, option: &str) -> Result<(String, String), String> {
    let malformed =
        || format!("{option} expects a library entry 'lib/<abi>/<file>.so', got '{value}'");
    let mut parts = value.split('/');
    let root = parts.next().ok_or_else(malformed)?;
    let abi = parts.next().ok_or_else(malformed)?;
    let file = parts.next().ok_or_else(malformed)?;
    if root != "lib"
        || abi.is_empty()
        || parts.next().is_some()
        || file.len() <= 3
        || !file.ends_with(".so")
    {
        return Err(malformed());
    }
    Ok((value.to_owned(), abi.to_owned()))
}

fn print_dex_multidex_help() {
    println!(
        "USAGE:\n  nexora-shield dex-multidex-verify <classes.dex> [classes2.dex ...]\n\n\
Validates canonical numbering and every DEX in the set."
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn native_lib_entry_parses_entry_and_abi() {
        let (entry, abi) =
            parse_native_lib_entry("lib/arm64-v8a/libfoo.so", "--exclude-native-lib")
                .expect("valid entry");
        assert_eq!(entry, "lib/arm64-v8a/libfoo.so");
        assert_eq!(abi, "arm64-v8a");
        let (entry, abi) = parse_native_lib_entry("lib/x86_64/libbar.so", "--protect-native-lib")
            .expect("valid entry");
        assert_eq!(entry, "lib/x86_64/libbar.so");
        assert_eq!(abi, "x86_64");
    }

    #[test]
    fn native_lib_entry_refuses_malformed_values() {
        for value in [
            "libfoo.so",
            "lib/libfoo.so",
            "lib/arm64-v8a/",
            "lib/arm64-v8a/libfoo",
            "lib/arm64-v8a/sub/libfoo.so",
            "assets/libfoo.so",
            "",
        ] {
            assert!(
                parse_native_lib_entry(value, "--exclude-native-lib").is_err(),
                "must refuse: {value:?}"
            );
        }
    }

    #[test]
    fn native_lib_selection_threads_entry_abi_and_decision() {
        let mut selection = NativeLibrarySelection::new();
        for (option, value) in [
            ("--exclude-native-lib", "lib/arm64-v8a/libfoo.so"),
            ("--protect-native-lib", "lib/arm64-v8a/libbar.so"),
        ] {
            let (entry, abi) = parse_native_lib_entry(value, option).expect("valid entry");
            selection.set(&entry, &abi, option == "--protect-native-lib");
        }
        assert_eq!(
            selection.decision("lib/arm64-v8a/libfoo.so", "arm64-v8a"),
            Some(false)
        );
        assert_eq!(
            selection.decision("lib/arm64-v8a/libbar.so", "arm64-v8a"),
            Some(true)
        );
        // A decision never applies across ABIs.
        assert_eq!(
            selection.decision("lib/arm64-v8a/libfoo.so", "x86_64"),
            None
        );
    }
}
