# Atestación con Play Integrity — fase G (ronda 10)

Estado: **implementada, opcional, apagada por defecto**. El proveedor
es Play Integrity (decisión de Pedro, 2026-12-04). La verificación
real exige un dispositivo con Play y la app distribuida por Play;
nada de eso se finge en CI (ver §6).

Referencias: `crates/shield-attestation/src/play_integrity.rs`
(veredicto + política del servidor),
`crates/shield-core/src/attestation_flow.rs` (adaptador de flujo),
`crates/shield-native/src/play_integrity.rs` (adaptador JNI),
`work/round9/attestation/DESIGN.md` (diseño base, ronda 9),
`PLAN-ROUND-10.md` §9 (alcance de la fase).

## 1. Opción de perfil

| Opción | Valor por defecto | Dónde |
|---|---|---|
| `attestation` (YAML `protections: attestation: true`) | `false` en **todos** los perfiles (Standard, Hardened, Maximum, Custom) | `crates/shield-core/src/profile.rs`, `policy.rs` (`resolve`: `(C::Attestation, false, overrides.attestation)`) |

Apagada, el grafo se comporta exactamente como antes: el stage
`Attestation` queda `WhenSelected` y no bloquea `ensure_ready()`.
Encendida sin proveedor configurado, la ejecución falla cerrada
antes de producir salida con el error exacto
`NO_ATTESTATION_PROVIDER` (`crates/shield-core/src/attestation_executor.rs`).
Encendida con proveedor, el stage solo promociona si la
verificación pasa, **después de `final_verify`, contra el APK
final firmado** (`executor.rs`: la evaluación corre tras la
verificación final; `promote_runtime_stages` exige el detalle
verificado o falla cerrado).

## 2. Flujo

1. El protector (o el servidor) emite un reto: `application_id`,
   `build_id`, `purpose` (`production-attestation`), `session_id`
   (16 B), `nonce` (32 B), ventana de validez. TTL por defecto
   **120 s**, máximo **10 min** (`DEFAULT_CHALLENGE_TTL_MS`,
   `MAX_CHALLENGE_TTL_MS`). El reto se consume exactamente una
   vez (`ReplayGuard`).
2. El cliente pide el token a Play Integrity con ese reto como
   nonce: el adaptador JNI envía `play_integrity_nonce(reto)` —
   el nonce de 32 B en base64url sin padding (43 caracteres,
   dentro de la ventana 16–500 de Play) — en una petición
   **Classic** (`IntegrityTokenRequest.setNonce`). El token es
   opaco para el cliente: nunca se interpreta en el dispositivo.
3. El cliente envía el token al servidor de Pedro.
4. El servidor llama a Google
   (`playintegrity.googleapis.com/v1/{package}:decodeIntegrityToken`)
   con su cuenta de servicio y evalúa el `tokenPayloadExternal`
   decodificado con `PlayIntegrityVerdictPolicy`.
5. Solo un veredicto `Verified` promociona el stage; cualquier
   rechazo o error falla la ejecución cerrada, sin APK.

El adaptador de flujo (`AttestationFlowVerifier`, en
`shield-core`) ejecuta estos pasos contra el `AttestationVerifier`
del grafo y se adjunta con
`OrdinaryProductionExecutor::with_attestation_verifier`. En CI usa
el doble HMAC como proveedor + verificador; en producción el
proveedor es el adaptador JNI y el verificador es el servidor de
Pedro.

## 3. Qué exige el servidor (G0, valores aplicados por defecto)

`PlayIntegrityVerdictPolicy::default()` — registrados
explícitamente en código y aquí:

| Campo del veredicto | Exigencia por defecto |
|---|---|
| `deviceIntegrity.deviceRecognitionVerdict` | `MEETS_DEVICE_INTEGRITY` **obligatorio**; `MEETS_BASIC_INTEGRITY` solo se rechaza |
| `MEETS_STRONG_INTEGRITY` | **No** obligatorio por defecto (la atestación por hardware no es universal; exigirla recortaría la cobertura a dispositivos Strong) |
| `appIntegrity.appRecognitionVerdict` | `PLAY_RECOGNIZED` **obligatorio** |
| `accountDetails.appLicensingVerdict` | **No** obligatorio por defecto (las apps gratuitas no tienen licencia que comprobar; una app de pago lo activa con `require_licensed: true`) |
| Ligadura (siempre, sin opción de relajar) | `requestPackageName` y `appIntegrity.packageName` == `application_id` del reto; `requestDetails.nonce` == `play_integrity_nonce(reto)`; `requestDetails.timestampMillis` dentro de `[issued, expires]` del reto |

Un rechazo es siempre un `AttestationError` con la razón exacta,
nunca un veredicto `Rejected` con lista de checks a medias
(DESIGN.md §4). Checks de una verificación válida:
`challenge_validity`, `evidence_binding`, `provider_match`,
`token_decoded`, `request_binding`, `app_integrity`,
`device_integrity`, `account_details`.

## 4. Sin red (G0)

**Deny por defecto para lo que exige atestación verificada.**
Sin el round-trip al servidor no hay veredicto, y la función que
exige atestación no se concede; la etapa de build falla cerrada
(no hay red → no hay promoción → no hay APK). El
`OfflinePolicy::default_action` global (`Degrade`) **no cambia**:
sigue valiendo solo para funciones que no exigen atestación.

## 5. Claves de la cuenta de servicio (G0)

Rotación recomendada: **90 días**
(`SERVICE_ACCOUNT_KEY_ROTATION_DAYS`). Es operativa y ocurre en
el servidor de Pedro (crear llave nueva, actualizar el servidor,
borrar la vieja); este repo no puede imponerla y no la finge.
Las credenciales viven **solo** en el servidor: nunca en el repo,
nunca en el APK, nunca en archivos de trabajo.

Datos que debe aportar Pedro (PLAN-ROUND-10 §9.3): Play Integrity
API activada en Google Cloud para el proyecto vinculado a la app,
proyecto de Cloud vinculado + cuenta de servicio con permiso para
`decodeIntegrityToken`, y el `application_id` (ya lo tiene el
build).

## 6. Límites honestos

- **En CI no se verifica un veredicto real**: no hay Play Store
  en el emulador ni en el host. Los tests usan el doble HMAC
  (round-trip completo) y vectores JSON del veredicto decodificado.
  La verificación real exige un dispositivo con Play y la app
  distribuida por Play.
- **Sideload / emulador sin Play**: la atestación no está
  disponible; el stage lo registra (`ProviderUnavailable`) y la
  función que la exige no se concede.
- **Petición Classic, no Standard**: se usa Classic a propósito,
  porque toma el nonce del servidor directamente y es el flujo
  que el diseño especifica. Standard liga con `requestHash` en
  vez de nonce y exige un paso previo de `prepareIntegrityToken`;
  migrar a Standard cambiaría la comprobación del servidor (el
  veredicto llevaría `requestHash`, no `nonce`) y queda como
  trabajo futuro, no hecho aquí.
- **Cuota Classic**: 5 peticiones por minuto por instancia de app
  (límite de Google). El adaptador se llama en checkpoints con
  sentido, no por cada llamada de API.
- **El stub HMAC sigue siendo solo un doble de pruebas.** No es
  verificador de producción y nada en esta fase lo presenta como
  tal: un HMAC compartido solo prueba que quien acuñó el token
  tenía la clave; no autentica un dispositivo.
- **Integración pendiente del stub Java**: el adaptador JNI
  existe y exporta `Java_dev_nexora_shield_NativeShield_nInstallPlayIntegrity`
  (registrado en `RUNTIME_JNI_EXPORTS`), pero el stub smali aún
  no lo invoca: falta que la imagen de runtime lleve el número de
  proyecto de Cloud y el flag de atestación para llamarlo en el
  inicio cuando el perfil la activa. Ese cableado es mecánico
  (una llamada JNI + un campo en la imagen) y queda para la
  siguiente iteración; mientras tanto el proveedor se instala
  desde el lado Java con `nInstallPlayIntegrity(context,
  cloudProjectNumber)` y se obtiene con
  `play_integrity_provider()`.

## 7. Privacidad

La petición lleva solo lo del diseño (DESIGN.md §3):
`application_id`, `build_id`, función, riesgo local normalizado,
proveedor, token opaco y reto. Cero identificadores estables del
dispositivo, cero metadatos libres. El `Debug` de la evidencia
redacta el token (`[REDACTED]`, solo su longitud).
