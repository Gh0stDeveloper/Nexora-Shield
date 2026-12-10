#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

//! Round 8 user-profile tests: parsing, exact errors, resolution to the
//! effective policy, the Standard default, and the JSON schema round-trip.

use nexora_shield_core::{
    parse_user_profile, EffectiveProductionPolicy, ProductionControl, ProductionOverrides,
    ProfileBase, ProtectionProfile, UserProfile,
};

const SCHEMA_JSON: &str = include_str!("../../../schemas/nexora-shield.schema.json");
const EXAMPLE_YAML: &str = include_str!("../../../schemas/examples/user-profile.yaml");

const ALL_PROTECTIONS: [&str; 9] = [
    "rename",
    "control-flow",
    "strings",
    "packer",
    "vm",
    "guard",
    "rasp",
    "diversity",
    "attestation",
];

fn parse_err(text: &str) -> String {
    parse_user_profile(text)
        .map(|profile| format!("unexpectedly parsed: {profile:?}"))
        .unwrap_err()
        .to_string()
}

#[test]
fn minimal_profile_is_valid_and_uses_the_hardened_base() {
    let parsed = parse_user_profile("profile: hardened\n").expect("minimal profile parses");
    assert_eq!(parsed.base, ProfileBase::Hardened);
    assert_eq!(parsed.rename, None);
    let resolved = parsed.resolve().expect("minimal profile resolves");
    assert_eq!(resolved.base, ProfileBase::Hardened);
    // Round 11 Fase E, tarea 1 (PLAN §7.1/§8.4): Hardened defaults
    // to safe rename only — the control-flow/string layers stay
    // off unless the user opts into the full obfuscation.
    assert!(resolved.rename);
    assert!(!resolved.control_flow);
    let standard = EffectiveProductionPolicy::resolve(
        ProtectionProfile::Hardened,
        &ProductionOverrides::default(),
    )
    .expect("hardened resolves");
    assert_eq!(resolved.policy, standard);
}

#[test]
fn empty_document_is_a_valid_minimal_profile() {
    let parsed = parse_user_profile("# nothing but a comment\n\n").expect("empty parses");
    assert_eq!(parsed, UserProfile::default());
}

#[test]
fn full_custom_profile_resolves_every_control() {
    let parsed = parse_user_profile(
        "profile: custom\nprotections:\n  rename: true\n  control-flow: true\n  strings: true\n  packer: true\n  vm: true\n  guard: true\n  rasp: true\n  diversity: true\n  attestation: true\n",
    )
    .expect("full profile parses");
    let resolved = parsed.resolve().expect("full profile resolves");
    assert_eq!(resolved.base, ProfileBase::Custom);
    assert!(resolved.policy.enabled(ProductionControl::DataProtection));
    assert!(resolved.policy.enabled(ProductionControl::VmShield));
    assert!(resolved.policy.enabled(ProductionControl::Diversity));
    assert!(resolved.policy.enabled(ProductionControl::IntegrityGraph));
    assert!(resolved.policy.enabled(ProductionControl::RaspRuntime));
    assert!(resolved.policy.enabled(ProductionControl::Attestation));
    // No a-la-carte option maps to the native shield in this round.
    assert!(!resolved.policy.enabled(ProductionControl::NativeShield));
    let (carrier, overrides) = resolved.production_inputs();
    assert_eq!(carrier, ProtectionProfile::Standard);
    assert_ne!(overrides, ProductionOverrides::default());
}

#[test]
fn unknown_protection_is_an_exact_error() {
    assert_eq!(
        parse_err("protections:\n  teleport: true\n"),
        "invalid request: unknown protection 'teleport'"
    );
}

#[test]
fn malformed_yaml_is_an_exact_error() {
    assert_eq!(
        parse_err("profile hardened\n"),
        "invalid request: malformed profile YAML at line 1: expected 'key: value'"
    );
    assert_eq!(
        parse_err("protections:\n\tvm: true\n"),
        "invalid request: malformed profile YAML at line 2: tabs are not allowed for indentation"
    );
    assert_eq!(
        parse_err("protections:\n    vm: true\n"),
        "invalid request: malformed profile YAML at line 2: protections entries must be indented with two spaces"
    );
}

#[test]
fn invalid_values_are_exact_errors() {
    assert_eq!(
        parse_err("protections:\n  rename: maybe\n"),
        "invalid request: invalid value for protection 'rename': expected 'true' or 'false', got 'maybe'"
    );
    assert_eq!(
        parse_err("profile: banana\n"),
        "invalid request: unknown base profile 'banana'"
    );
    assert_eq!(
        parse_err("schema: 1\n"),
        "invalid request: unknown profile field 'schema'"
    );
}

#[test]
fn duplicate_keys_are_exact_errors() {
    assert_eq!(
        parse_err("profile: hardened\nprofile: standard\n"),
        "invalid request: duplicate profile field 'profile'"
    );
    assert_eq!(
        parse_err("protections:\n  vm: true\n  vm: false\n"),
        "invalid request: duplicate protection 'vm'"
    );
}

#[test]
fn no_profile_means_the_standard_default() {
    let resolved = UserProfile::default()
        .resolve()
        .expect("default profile resolves");
    assert_eq!(resolved.base, ProfileBase::Standard);
    // Round 11 Fase E, tarea 1 (PLAN §7.1: "Standard/Custom no
    // cambian"): Standard keeps its round-10 behaviour — rename
    // runs, the flow layers stay off (now by profile, before for
    // want of a Diversity seed).
    assert!(resolved.rename);
    assert!(!resolved.control_flow);
    let standard = EffectiveProductionPolicy::resolve(
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
    )
    .expect("standard resolves");
    assert_eq!(resolved.policy, standard);
    let (carrier, overrides) = resolved.production_inputs();
    assert_eq!(carrier, ProtectionProfile::Standard);
    // The requested name travels on the overrides so the evidence can
    // tell it from the carrier (round 8, R5, H1); every control
    // override stays at its default.
    let expected = ProductionOverrides {
        requested_profile: Some("standard".to_owned()),
        ..ProductionOverrides::default()
    };
    assert_eq!(overrides, expected);
}

#[test]
fn downgrade_of_a_mandatory_control_is_rejected() {
    let parsed = parse_user_profile("profile: standard\nprotections:\n  guard: false\n")
        .expect("downgrade profile parses");
    assert_eq!(
        parsed
            .resolve()
            .map(|resolved| format!("unexpectedly resolved: {resolved:?}"))
            .unwrap_err()
            .to_string(),
        "invalid request: profile requires control 'integrity-graph'; disabling it is forbidden"
    );
}

#[test]
fn strings_or_packer_enable_data_protection() {
    for (strings, packer, enabled) in [
        (Some(true), None, true),
        (None, Some(true), true),
        (Some(false), Some(true), true),
        (Some(false), Some(false), false),
        (None, None, false),
    ] {
        let mut profile = UserProfile {
            base: ProfileBase::Custom,
            ..UserProfile::default()
        };
        profile.strings = strings;
        profile.packer = packer;
        let resolved = profile.resolve().expect("strings/packer profile resolves");
        assert_eq!(
            resolved.policy.enabled(ProductionControl::DataProtection),
            enabled,
            "strings={strings:?} packer={packer:?}"
        );
    }
}

#[test]
fn disabled_dex_options_are_expressible_and_record_the_requested_profile() {
    // Round 8, R5: the DEX switch exists now — a profile that turns
    // renaming or control-flow off translates to the lane instead of
    // failing, and the requested base name travels on the overrides
    // so the evidence can tell it from the carrier it executed under.
    for key in ["rename", "control-flow"] {
        let parsed = parse_user_profile(&format!("protections:\n  {key}: false\n"))
            .expect("dex-off profile parses");
        let resolved = parsed.resolve().expect("dex-off profile resolves");
        let (carrier, overrides) = resolved.production_inputs();
        assert_eq!(carrier, ProtectionProfile::Standard);
        assert_eq!(overrides.requested_profile.as_deref(), Some("standard"));
    }
    // A custom profile records its own base name, not the carrier's:
    // requested "custom", applied "standard".
    let parsed = parse_user_profile(
        "profile: custom\nprotections:\n  rename: false\n  control-flow: false\n",
    )
    .expect("custom dex-off profile parses");
    let resolved = parsed.resolve().expect("custom dex-off profile resolves");
    let (carrier, overrides) = resolved.production_inputs();
    assert_eq!(carrier, ProtectionProfile::Standard);
    assert_eq!(overrides.requested_profile.as_deref(), Some("custom"));
}

#[test]
fn schema_round_trip_example_validates_against_the_schema() {
    let schema: serde_json::Value =
        serde_json::from_str(SCHEMA_JSON).expect("schema is valid JSON");
    let properties = schema.get("properties").expect("schema has properties");
    let profile = properties.get("profile").expect("schema has profile");
    let bases: Vec<&str> = profile
        .get("enum")
        .expect("profile has enum")
        .as_array()
        .expect("profile enum is an array")
        .iter()
        .map(|value| value.as_str().expect("base is a string"))
        .collect();
    assert_eq!(bases, ["standard", "hardened", "maximum", "custom"]);
    assert!(
        !schema
            .get("required")
            .expect("schema has required")
            .as_array()
            .expect("required is an array")
            .iter()
            .any(|value| value.as_str() == Some("profile")),
        "the base profile is optional in the schema"
    );

    let protections = properties
        .get("protections")
        .expect("schema has protections");
    let keys: Vec<&str> = protections
        .get("properties")
        .expect("protections has properties")
        .as_object()
        .expect("protections properties is an object")
        .keys()
        .map(String::as_str)
        .collect();
    for protection in ALL_PROTECTIONS {
        assert!(
            keys.contains(&protection),
            "schema is missing protection '{protection}'"
        );
    }
    assert_eq!(keys.len(), ALL_PROTECTIONS.len());
    for protection in ALL_PROTECTIONS {
        let option = protections["properties"][protection].clone();
        assert_eq!(option["type"].as_str(), Some("boolean"));
        assert!(
            option["description"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "protection '{protection}' needs a plain-language description"
        );
    }

    // The shipped example parses, resolves, and matches its declared base.
    let parsed = parse_user_profile(EXAMPLE_YAML).expect("example parses");
    let resolved = parsed.resolve().expect("example resolves");
    assert_eq!(resolved.base, ProfileBase::Hardened);
    assert!(resolved.policy.enabled(ProductionControl::DataProtection));
    assert!(resolved.policy.enabled(ProductionControl::RaspRuntime));
    assert!(!resolved.policy.enabled(ProductionControl::VmShield));
    assert!(!resolved.policy.enabled(ProductionControl::Attestation));
}
