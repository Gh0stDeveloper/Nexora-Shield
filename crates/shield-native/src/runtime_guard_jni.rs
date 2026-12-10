use super::{image, reject};
use crate::obfuscated_messages::{
    MSG_ANDROID_GUARD_OBSERVATION_OR_VERIFICATION_FAILED, MSG_APK_GUARD_ALREADY_INITIALIZED,
    MSG_APK_GUARD_WAS_NOT_INITIALIZED, MSG_RASP_DENIED_THE_PROTECTED_OPERATION,
    MSG_RASP_REQUIRES_REVERIFICATION_OR_DENIAL,
    MSG_SPLIT_APK_GUARD_REQUIRES_SPLIT_AWARE_PROTECTION,
};
use crate::{RuntimeApkGuard, RuntimeError};
use jni::{
    objects::{JByteArray, JClass, JObject, JObjectArray, JString, JValue},
    sys::jint,
    JNIEnv,
};
use nexora_shield_integrity::{CertificateObservation, PackageObservation, Sha256Digest};
use nexora_shield_rasp::{
    DebugObservation, EmulatorObservation, FridaObservation, HookInjectionObservation, PolicyMode,
    RaspResponse, ResponseDecision, RiskLevel,
};
use std::{io::Read, path::Path, sync::OnceLock};

struct ActiveGuard {
    guard: RuntimeApkGuard,
    debuggable: bool,
    emulator: EmulatorObservation,
    application_id: String,
}
static GUARD: OnceLock<ActiveGuard> = OnceLock::new();
type Result<T> = std::result::Result<T, RuntimeError>;
fn failed() -> RuntimeError {
    RuntimeError::obfuscated(MSG_ANDROID_GUARD_OBSERVATION_OR_VERIFICATION_FAILED)
}

pub(super) fn check(env: &mut JNIEnv<'_>) -> Result<()> {
    if image()?.guard_key.is_none() {
        return Ok(());
    }
    let guard = GUARD
        .get()
        .ok_or(RuntimeError::obfuscated(MSG_APK_GUARD_WAS_NOT_INITIALIZED))?;
    let decision = decision(env, guard)?;
    // Silent corruption (round 10 phase D): a fused CorruptKey
    // decision arms the poison and lets the protected call
    // proceed — it then fails at the content decrypt with the
    // generic error, as if the data were corrupt. No log, no
    // toast, no error naming the check.
    if decision.effective_response == RaspResponse::CorruptKey {
        RuntimeApkGuard::apply_response(&decision);
        return Ok(());
    }
    if matches!(
        decision.effective_response,
        RaspResponse::RequireReverification | RaspResponse::DenySensitiveOperation
    ) {
        return Err(RuntimeError::obfuscated(
            MSG_RASP_DENIED_THE_PROTECTED_OPERATION,
        ));
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_start(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    context: JObject<'_>,
) -> jint {
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| start(&mut env, &context)));
    if let Ok(Ok(status)) = result {
        status
    } else {
        reject(&mut env);
        -1
    }
}

fn start(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Result<i32> {
    let active = collect_and_verify(env, context)?;
    let result = decision(env, &active)?;
    // Silent corruption (round 10 phase D): arm the poison and
    // start normally — the first content open then fails closed
    // with the generic error, as if the data were corrupt.
    if result.effective_response == RaspResponse::CorruptKey {
        RuntimeApkGuard::apply_response(&result);
    } else if matches!(
        result.effective_response,
        RaspResponse::RequireReverification | RaspResponse::DenySensitiveOperation
    ) {
        return Err(RuntimeError::obfuscated(
            MSG_RASP_REQUIRES_REVERIFICATION_OR_DENIAL,
        ));
    }
    GUARD
        .set(active)
        .map_err(|_| RuntimeError::obfuscated(MSG_APK_GUARD_ALREADY_INITIALIZED))?;
    let level = match result.risk_level {
        RiskLevel::Clean => 0,
        RiskLevel::Observed => 1,
        RiskLevel::Elevated => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    };
    let signals = i32::try_from(result.signals_evaluated).map_err(|_| failed())?;
    Ok((1 << 25)
        | if result.policy_mode == PolicyMode::ReportOnly {
            1 << 24
        } else {
            0
        }
        | (level << 16)
        | signals)
}

fn collect_and_verify(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Result<ActiveGuard> {
    let package = string_call(env, context, "getPackageName")?;
    let info = env
        .call_method(
            context,
            "getApplicationInfo",
            "()Landroid/content/pm/ApplicationInfo;",
            &[],
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let path = string_field(env, &info, "sourceDir")?;
    let splits = env
        .get_field(&info, "splitSourceDirs", "[Ljava/lang/String;")
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    if !splits.is_null()
        && env
            .get_array_length(&JObjectArray::from(splits))
            .map_err(|_| failed())?
            != 0
    {
        return Err(RuntimeError::obfuscated(
            MSG_SPLIT_APK_GUARD_REQUIRES_SPLIT_AWARE_PROTECTION,
        ));
    }
    let flags = env
        .get_field(&info, "flags", "I")
        .and_then(jni::objects::JValueOwned::i)
        .map_err(|_| failed())?;
    let sdk = env
        .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")
        .and_then(jni::objects::JValueOwned::i)
        .map_err(|_| failed())?;
    let manager = env
        .call_method(
            context,
            "getPackageManager",
            "()Landroid/content/pm/PackageManager;",
            &[],
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let name = JObject::from(env.new_string(&package).map_err(|_| failed())?);
    let package_info = env
        .call_method(
            &manager,
            "getPackageInfo",
            "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;",
            &[
                JValue::Object(&name),
                JValue::Int(if sdk >= 28 { 0x0800_0000 } else { 0x40 }),
            ],
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let certificate = observe_signer(env, &package_info, sdk)?;
    let version = if sdk >= 28 {
        u64::try_from(
            env.call_method(&package_info, "getLongVersionCode", "()J", &[])
                .and_then(jni::objects::JValueOwned::j)
                .map_err(|_| failed())?,
        )
        .map_err(|_| failed())?
    } else {
        u64::from(u32::from_ne_bytes(
            env.get_field(&package_info, "versionCode", "I")
                .and_then(jni::objects::JValueOwned::i)
                .map_err(|_| failed())?
                .to_ne_bytes(),
        ))
    };
    let application_id = package.clone();
    let package = PackageObservation::new(package, version, None).map_err(|_| failed())?;
    let guard = RuntimeApkGuard::verify(Path::new(&path), image()?, certificate, package)?;
    let fingerprint = build_field(env, "FINGERPRINT")?.to_ascii_lowercase();
    let model = build_field(env, "MODEL")?.to_ascii_lowercase();
    let hardware = build_field(env, "HARDWARE")?.to_ascii_lowercase();
    // Round 11 Fase D, tarea 4: all six emulator fields are
    // collected now — before D4 only the first two were, and the
    // other four stayed at their defaults, so the fusion never
    // saw them. The QEMU transport and the hypervisor hardware
    // string are the strong signals; the sensor count and the
    // telephony type are Weak by design and read leniently (a
    // failed read is "no signal", never a boot failure).
    let emulator = EmulatorObservation {
        generic_build_profile: fingerprint.contains("generic"),
        emulator_device_profile: ["sdk_", "gphone", "emulator"]
            .iter()
            .any(|value| model.contains(value) || fingerprint.contains(value)),
        qemu_transport_present: Path::new("/dev/qemu_pipe").exists()
            || Path::new("/dev/socket/qemud").exists(),
        hypervisor_artifact_present: ["ranchu", "goldfish", "qemu"]
            .iter()
            .any(|value| hardware.contains(value)),
        sparse_sensor_profile: sensor_count(env, context)
            .map_or(false, |count| count < SPARSE_SENSOR_THRESHOLD),
        missing_telephony_profile: phone_type_none(env, context).unwrap_or(false),
    };
    Ok(ActiveGuard {
        guard,
        debuggable: flags & 2 != 0,
        emulator,
        application_id,
    })
}

fn decision(env: &mut JNIEnv<'_>, active: &ActiveGuard) -> Result<ResponseDecision> {
    let status = proc_text("/proc/self/status", 64 * 1024)?;
    let tracer = status
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .ok_or_else(failed)?
        .trim()
        .parse::<u32>()
        .map_err(|_| failed())?;
    let connected = env
        .call_static_method("android/os/Debug", "isDebuggerConnected", "()Z", &[])
        .and_then(jni::objects::JValueOwned::z)
        .map_err(|_| failed())?;
    let waiting = env
        .call_static_method("android/os/Debug", "waitingForDebugger", "()Z", &[])
        .and_then(jni::objects::JValueOwned::z)
        .map_err(|_| failed())?;
    let debug = DebugObservation {
        application_debuggable: active.debuggable,
        debugger_connected: connected,
        waiting_for_debugger: waiting,
        tracer_pid: Some(tracer),
        ..DebugObservation::default()
    };
    // Round 11 Fase C tarea 4: fuse the load-time observation
    // recorded by `JNI_OnLoad` into the start-time observation
    // before deciding. A debugger present at load and gone
    // before `nStart` still contributes its family; the same
    // fact seen at both moments still counts once (the
    // corruption gate deduplicates by family). The policy
    // applied here is unchanged — it is the guard's own.
    let debug = match crate::load_guard::get() {
        Some(load) => load.merge_debug(&debug),
        None => debug,
    };
    let mut maps = proc_text("/proc/self/maps", 4 * 1024 * 1024)?.to_ascii_lowercase();
    if let Some(load) = crate::load_guard::get() {
        maps = load.merged_maps(maps);
    }
    let count = [
        "frida-agent",
        "libfrida-gadget",
        "libxposed_art",
        "libsubstrate",
    ]
    .iter()
    .filter(|name| maps.contains(**name))
    .count();
    let hooks = HookInjectionObservation {
        injected_library_count: u16::try_from(count).map_err(|_| failed())?,
        ..HookInjectionObservation::default()
    };
    // Round 10 phase D: the procfs observation feeds the fused
    // corruption gate (Frida maps/port, rwx mappings, Xposed /
    // Substrate, virtual containers, JDWP agent). The TCP tables
    // are read fail-open at collection — a missing table is no
    // evidence, never clean proof. Self-ptrace is not attempted
    // here: it needs a forked child to be safe, and the native
    // collector does not provide it yet, so the field stays false
    // (no evidence) until that collector exists.
    let procfs = FridaObservation {
        maps_text: maps,
        status_text: status,
        tcp_text: std::fs::read_to_string("/proc/net/tcp").unwrap_or_default(),
        tcp6_text: std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default(),
        application_id: active.application_id.clone(),
        self_ptrace_failed: false,
    };
    let (_, _, decision) = active
        .guard
        .evaluate_procfs(&debug, &active.emulator, &hooks, &procfs);
    Ok(decision)
}
fn proc_text(path: &str, limit: u64) -> Result<String> {
    let file = std::fs::File::open(path).map_err(|_| failed())?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| failed())?;
    if u64::try_from(bytes.len()).map_err(|_| failed())? > limit {
        return Err(failed());
    }
    String::from_utf8(bytes).map_err(|_| failed())
}
fn string_call(env: &mut JNIEnv<'_>, object: &JObject<'_>, method: &str) -> Result<String> {
    let value = env
        .call_method(object, method, "()Ljava/lang/String;", &[])
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let text = JString::from(value);
    let value = env.get_string(&text).map_err(|_| failed())?;
    value.to_str().map(str::to_owned).map_err(|_| failed())
}
fn string_field(env: &mut JNIEnv<'_>, object: &JObject<'_>, field: &str) -> Result<String> {
    let value = env
        .get_field(object, field, "Ljava/lang/String;")
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let text = JString::from(value);
    let value = env.get_string(&text).map_err(|_| failed())?;
    value.to_str().map(str::to_owned).map_err(|_| failed())
}
fn build_field(env: &mut JNIEnv<'_>, field: &str) -> Result<String> {
    let value = env
        .get_static_field("android/os/Build", field, "Ljava/lang/String;")
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let text = JString::from(value);
    let value = env.get_string(&text).map_err(|_| failed())?;
    value.to_str().map(str::to_owned).map_err(|_| failed())
}

/// Fewer sensors than this counts as an "unusually sparse"
/// sensor profile (round 11 Fase D, tarea 4). The threshold is
/// deliberately conservative: a real phone carries ten or more
/// sensors, and the stock emulator image exposes a rich set too,
/// so this Weak/Low signal fires only for a sensor-stripped
/// image — it can never decide on its own, only add to the
/// fusion.
const SPARSE_SENSOR_THRESHOLD: usize = 3;

/// How many sensors the device exposes, via
/// `SensorManager.getSensorList(TYPE_ALL)`. `None` when the
/// service or the list cannot be read — the caller treats that
/// as "no signal", not as a boot failure: a failed sensor read
/// on a real device must never break the boot over a Weak
/// signal.
fn sensor_count(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Option<usize> {
    let service = env.new_string("sensor").ok()?;
    let manager = env
        .call_method(
            context,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&JObject::from(service))],
        )
        .and_then(jni::objects::JValueOwned::l)
        .ok()?;
    if manager.is_null() {
        return Some(0);
    }
    let list = env
        .call_method(
            &manager,
            "getSensorList",
            "(I)Ljava/util/List;",
            &[JValue::Int(-1)],
        )
        .and_then(jni::objects::JValueOwned::l)
        .ok()?;
    if list.is_null() {
        return Some(0);
    }
    let size = env
        .call_method(&list, "size", "()I", &[])
        .and_then(jni::objects::JValueOwned::i)
        .ok()?;
    usize::try_from(size).ok()
}

/// Whether the device reports no telephony (`PHONE_TYPE_NONE`),
/// via `TelephonyManager.getPhoneType()`. A missing
/// `TelephonyManager` service counts as missing telephony.
/// `None` when the service cannot be read — the caller treats
/// that as "no signal", not as a boot failure (same leniency
/// as `sensor_count`: a Weak signal never breaks the boot).
fn phone_type_none(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Option<bool> {
    let service = env.new_string("phone").ok()?;
    let manager = env
        .call_method(
            context,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&JObject::from(service))],
        )
        .and_then(jni::objects::JValueOwned::l)
        .ok()?;
    if manager.is_null() {
        return Some(true);
    }
    let phone_type = env
        .call_method(&manager, "getPhoneType", "()I", &[])
        .and_then(jni::objects::JValueOwned::i)
        .ok()?;
    Some(phone_type == 0)
}

fn observe_signer(
    env: &mut JNIEnv<'_>,
    package_info: &JObject<'_>,
    sdk: i32,
) -> Result<CertificateObservation> {
    let signatures = if sdk >= 28 {
        let signing = env
            .get_field(
                package_info,
                "signingInfo",
                "Landroid/content/pm/SigningInfo;",
            )
            .and_then(jni::objects::JValueOwned::l)
            .map_err(|_| failed())?;
        env.call_method(
            signing,
            "getApkContentsSigners",
            "()[Landroid/content/pm/Signature;",
            &[],
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?
    } else {
        env.get_field(
            package_info,
            "signatures",
            "[Landroid/content/pm/Signature;",
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?
    };
    let signatures = JObjectArray::from(signatures);
    if env.get_array_length(&signatures).map_err(|_| failed())? != 1 {
        return Err(failed());
    }
    let signer = env
        .get_object_array_element(&signatures, 0)
        .map_err(|_| failed())?;
    let der = env
        .call_method(signer, "toByteArray", "()[B", &[])
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let der = env
        .convert_byte_array(JByteArray::from(der))
        .map_err(|_| failed())?;
    if der.len() > 65536 {
        return Err(failed());
    }
    CertificateObservation::new([Sha256Digest::of(&der)], []).map_err(|_| failed())
}
