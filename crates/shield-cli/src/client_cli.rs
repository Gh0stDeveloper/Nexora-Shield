//! Fase 2 Grupo 3 — client-contract commands: emit the
//! client catalog JSON and validate a selection JSON, the
//! same documents the Fase 3 server serves and the Fase 4
//! native client (almost all C++) consumes
//! (`docs/CLIENT-CATALOG.md`).
//!
//! Exit codes are part of the contract: `0` success (for
//! `client-validate`, the selection is valid), `2` the
//! selection is invalid (the result JSON is still printed to
//! stdout, with every error and warning), `1` usage or I/O
//! error (message on stderr, no JSON). The protection-result
//! document is emitted by `protect --client-result` from the
//! run's own honest application record.

use nexora_shield_core::{client_catalog_json, validate_selection_json};
use std::fs;
use std::io::Read as _;
use std::path::PathBuf;

/// Exit code for a selection the validator rejected.
pub(crate) const EXIT_INVALID_SELECTION: i32 = 2;

pub(crate) fn run_client_catalog(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print_client_catalog_help();
        return Ok(());
    }
    let mut output = None;
    let mut index = 0_usize;
    while index < args.len() {
        match args[index].as_str() {
            "-o" | "--output" => {
                if output.is_some() {
                    return Err("duplicate --output".into());
                }
                output = Some(PathBuf::from(require_value(args, index, "--output")?));
                index += 2;
            }
            option => return Err(format!("unknown client-catalog option '{option}'")),
        }
    }
    let json = client_catalog_json();
    match output {
        // "-" is stdout, like --profile-file - is stdin.
        Some(path) if path.as_os_str() != "-" => {
            fs::write(&path, json).map_err(|error| error.to_string())?;
            println!("Client catalog: {}", path.display());
        }
        _ => print!("{json}"),
    }
    Ok(())
}

/// Validate one selection request JSON (file argument, or
/// stdin when the argument is `-` or omitted) and print the
/// result JSON to stdout. Returns the process exit code:
/// 0 when valid, [`EXIT_INVALID_SELECTION`] when not. A
/// malformed request is an invalid selection (the validator
/// answers `valid: false` with a stable code), never a usage
/// error; only unreadable input and bad options are `Err`.
pub(crate) fn run_client_validate(args: &[String]) -> Result<i32, String> {
    if wants_help(args) {
        print_client_validate_help();
        return Ok(0);
    }
    let input = match args {
        [] => None,
        [path] => Some(path.as_str()),
        [_, extra, ..] => {
            return Err(format!(
                "client-validate takes at most one request file, got extra '{extra}'"
            ));
        }
    };
    let request = match input {
        None | Some("-") => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|error| error.to_string())?;
            text
        }
        Some(path) => fs::read_to_string(path).map_err(|error| error.to_string())?,
    };
    let result = validate_selection_json(&request);
    print!("{result}");
    Ok(if selection_is_valid(&result) {
        0
    } else {
        EXIT_INVALID_SELECTION
    })
}

/// Whether a validation-result JSON document says
/// `"valid": true`. The document shape is ours (fixed fields,
/// pretty JSON from `validate_selection_json`), so the check
/// reads the exact field line instead of pulling a JSON
/// parser into the CLI for one boolean.
fn selection_is_valid(result_json: &str) -> bool {
    result_json
        .lines()
        .any(|line| line.trim() == "\"valid\": true,")
}

fn wants_help(args: &[String]) -> bool {
    args.iter().any(|value| value == "--help" || value == "-h")
}

fn require_value<'a>(args: &'a [String], index: usize, option: &str) -> Result<&'a str, String> {
    args.get(index + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("{option} requires a value"))
}

pub(crate) fn print_client_help() {
    println!(
        "Client-contract commands (docs/CLIENT-CATALOG.md):\n\
  client-catalog   Emit the client catalog JSON (modules, presets, responses, modes, compatibility rules)\n\
  client-validate  Validate a selection request JSON; exit 0 valid, 2 invalid, 1 usage/IO error\n\
  protect --client-result <file|->  Also emit the client-readable protection result JSON of the run"
    );
}

fn print_client_catalog_help() {
    println!(
        "USAGE:\n  nexora-shield client-catalog [--output <file>]\n\n\
Prints the versioned client catalog JSON to stdout, or writes it to <file> \
('-' is stdout). Deterministic: the same registry emits the same bytes."
    );
}

fn print_client_validate_help() {
    println!(
        "USAGE:\n  nexora-shield client-validate [request.json|-]\n\n\
Reads a selection request JSON (schema_version 1; stdin when the file is '-' \
or omitted), prints the validation result JSON to stdout and exits 0 when \
the selection is valid, 2 when it is invalid (errors and warnings are in \
the JSON), 1 on usage or I/O error."
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn selection_validity_reads_the_fixed_result_shape() {
        let valid = validate_selection_json(r#"{"schema_version":1,"preset":"standard"}"#);
        assert!(selection_is_valid(&valid), "{valid}");
        let invalid = validate_selection_json(r#"{"schema_version":1,"preset":"ultra"}"#);
        assert!(!selection_is_valid(&invalid), "{invalid}");
        let malformed = validate_selection_json("not json");
        assert!(!selection_is_valid(&malformed), "{malformed}");
    }

    #[test]
    fn client_validate_rejects_extra_arguments() {
        let args = vec!["a.json".to_owned(), "b.json".to_owned()];
        assert!(run_client_validate(&args).is_err());
    }

    #[test]
    fn client_catalog_rejects_unknown_and_duplicate_options() {
        assert!(run_client_catalog(&["--price".to_owned()]).is_err());
        let duplicate = vec![
            "--output".to_owned(),
            "a.json".to_owned(),
            "--output".to_owned(),
            "b.json".to_owned(),
        ];
        assert!(run_client_catalog(&duplicate).is_err());
    }
}
