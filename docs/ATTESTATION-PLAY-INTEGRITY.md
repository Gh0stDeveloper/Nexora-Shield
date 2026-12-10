# Atestación con Play Integrity — fase G (ronda 10) y puerta STRONG (ronda 11, fase D)

Estado: **implementada, opcional, apagada por defecto**. El proveedor
es Play Integrity (decisión de Pedro, 2026-12-04). La verificación
real exige un dispositivo con Play y la app distribuida por Play;
nada de eso se finge en CI (ver §6 y §8.6).

Referencias: `crates/shield-attestation/src/play_integrity.rs`
(veredicto + política del servidor),
`crates/shield-core/src/attestation_flow.rs` (adaptador de flujo),
`crates/shield-native/src/play_integrity.rs` (adaptador JNI),
`work/round9/attestation/DESIGN.md` (diseño base, ronda 9),
`PLAN-ROUND-10.md` §9 (alcance de la fase) y `PLAN-ROUND-11.md` §6
(fase D, ronda 11: puerta STRONG, atestación local, veredicto
cacheado y señales de emulador — documentados en §8).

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
- **Stub ya cableado (ronda 11, fase D, tarea 1).** El adaptador JNI
  existe y exporta `Java_dev_nexora_shield_NativeShield_nInstallPlayIntegrity`
  (registrado en `RUNTIME_JNI_EXPORTS`); el stub Smali ya lo invoca
  en `loadPackedDex` cuando el perfil activa la atestación
  (`installPlayIntegrityIfEnabled`, tras el preload de nativas y
  antes de la rama rewrap). El número de proyecto de Cloud y el flag
  viajan en la imagen de runtime como constantes 4100 (I64) y 4101
  (Bool); cualquier fallo se traga como `"play-integrity
  unavailable"` y nunca rompe el arranque. Detalle en §8 y en
  `work/round11/phase-d/PHASE-D-NOTES.md` §1.

## 7. Privacidad

La petición lleva solo lo del diseño (DESIGN.md §3):
`application_id`, `build_id`, función, riesgo local normalizado,
proveedor, token opaco y reto. Cero identificadores estables del
dispositivo, cero metadatos libres. El `Debug` de la evidencia
redacta el token (`[REDACTED]`, solo su longitud).

## 8. Ronda 11 — puerta STRONG, atestación local y veredicto cacheado (fase D)

Estado: **implementado, opcional, apagado por defecto**
(PLAN-ROUND-11.md §6, tareas 1–7; detalle por tarea en
`work/round11/phase-d/PHASE-D-NOTES.md` §1–§8). Referencias:
`crates/shield-core/src/policy.rs`
(`requires_strong_attestation`),
`crates/shield-core/src/attestation_executor.rs`
(`verify_strong_gate_outcome`),
`crates/shield-attestation/src/local_key.rs` (atestación local),
`crates/shield-attestation/src/cached_verdict.rs` (veredicto
cacheado), `crates/shield-core/src/packer.rs` (stub:
`installPlayIntegrityIfEnabled`,
`verifyLocalKeyAttestationIfEnabled`,
`verifyCachedVerdictIfEnabled`).

La ronda 10 (fase G) verificaba el veredicto en build-time con la
barra DEVICE + `PLAY_RECOGNIZED`. La ronda 11 añade la puerta por
hardware para el descifrador: con atestación activada, Hardened y
Maximum exigen `MEETS_STRONG_INTEGRITY`; Standard mantiene la barra
de la fase G. La atestación sigue apagada por defecto en todos los
perfiles, y cada método nuevo es una opción del usuario salvo que
vaya de la mano de otro protector (regla confirmada con Pedro,
2026-12-09): la atestación ofrece Play Integrity online o local
offline; el veredicto cacheado es opt-in explícito; las librerías
se eligen una a una (fase B). Excepción: el perfil Maximum, donde
STRONG es obligatorio por definición.

### 8.1 Qué datos aporta el usuario (plan-10 §9.3, sin cambios)

PLAN-ROUND-10 §9.3 sigue vigente sin cambios; la ronda 11 no añade
ningún dato nuevo, solo fija dónde vive cada uno en la imagen de
runtime:

- **Play Integrity API activada** en Google Cloud para el proyecto
  vinculado a la app (Play Console → App integrity → Play
  Integrity API).
- **Proyecto de Google Cloud vinculado + cuenta de servicio** con
  permiso para llamar a `decodeIntegrityToken`, para que el servidor
  decodifique el token. Las credenciales de esa cuenta viven en el
  servidor de Pedro, nunca en el APK ni en el repo.
- **Nombre del paquete** (`application_id`) — ya lo tiene el
  build.
- **Número de proyecto de Cloud** (constante de imagen 4100): lo
  aporta Pedro o el usuario del protector; **nunca se inventa**.
  Resolución: override explícito del material > variable de entorno
  `NEXORA_SHIELD_CLOUD_PROJECT_NUMBER` > `0`. Un valor presente
  pero no parseable falla cerrado (`InvalidRequest`), nunca se
  convierte en silencio en "ninguno". Por defecto `0` = ninguno:
  una app distribuida por Play no necesita número; el número solo
  hace falta para distribución fuera de Play. **El número sigue
  pendiente de Pedro.**
- **La app debe distribuirse por Play** (ver §8.2).

Qué decide activar el usuario, y dónde:

| Decisión | Por defecto | Efecto |
|---|---|---|
| `attestation` (opción de perfil) | `false` en todos los perfiles | Apagada, el grafo se comporta como en la fase G (§1); encendida, Hardened/Maximum exigen STRONG y Standard mantiene la barra DEVICE + `PLAY_RECOGNIZED` |
| Veredicto cacheado (`NEXORA_SHIELD_CACHED_VERDICT`) | `false` | Solo opt-in explícito; ver §8.4 |
| TTL máximo del veredicto cacheado (`NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS`) | 24 h (86 400 s) | Tope que el servidor no puede superar; `0` = por defecto |
| Pin de la clave del servidor (`NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN`, 64 caracteres hex) | ninguno | Sin pin, el veredicto activado falla cerrado |

Malformado ⇒ fail closed en los cuatro casos (el resolver del
executor devuelve el error exacto; nunca se asume un valor por
defecto silencioso).

### 8.2 La app debe distribuirse por Play

Play Integrity no funciona en apps instaladas fuera de Play
(sideload) ni en emuladores sin Play Store (plan-10 §9.3). Esto hay
que decirlo en el cliente, no esconderlo. Consecuencia en sideload:

1. No hay veredicto: el stub lo registra como
   `"play-integrity unavailable"` y sigue — la instalación nunca
   rompe el arranque por un fallo de atestación.
2. Sin evidencia registrada, la puerta falla cerrada: en build-time
   el gate rehúsa con la razón exacta (`attestation verification
   did not achieve MEETS_STRONG_INTEGRITY: ... the profile
   requires STRONG hardware attestation for the decryptor gate; no
   APK created`); en runtime el nativo rehúsa abrir una imagen
   que exige la puerta sin evidencia registrada, con el error
   genérico (sin detalle que nombre el chequeo).
3. El perfil lo registra: el detalle de evidencia lleva
   `strong_integrity=false` (y el motivo del proveedor), así que
   un arranque sin atestación queda auditado, no silenciado.

Con atestación apagada, el sideload se comporta exactamente como
antes (regresión de no-cambio de la fase G): el stage queda
`WhenSelected` y no bloquea. La atestación local de clave (§8.3)
es el camino offline cuando no hay Play, no un sustituto del
veredicto: también exige hardware real (StrongBox/TEE) y también
falla cerrada sin él.

### 8.3 Dos métodos de atestación: online y offline

El usuario activa la atestación (una sola opción); el runtime
prueba los métodos en orden y usa la primera evidencia que se
verifique. Cada fallo se traga como `"... unavailable"` y nunca
rompe el arranque.

| Método | Cuándo | Qué verifica |
|---|---|---|
| Play Integrity online (§2–§5) | Primero | El servidor decodifica el token con su cuenta de servicio; exige DEVICE + `PLAY_RECOGNIZED`, y STRONG cuando la puerta lo requiere |
| Atestación local de clave (offline) | Después, mismo flag (constante 4101) | La llave EC se genera en StrongBox (fallback TEE) en el primer arranque y se re-verifica en los siguientes; la cadena se verifica en el dispositivo contra los pins SHA-256 de las dos raíces de Google (legacy RSA-4096 y nueva ECDSA P-384, rotación 2026); el reto es SHA-256(ANDROID_ID \|\| packageName \|\| `"nexora-shield/local-attestation/v1"`) |
| Veredicto cacheado (§8.4) | Último, solo si está activado (constante 4103) y sin evidencia ya registrada | Firma del servidor sobre el canónico, con TTL |

La atestación local rechaza: cadenas de raíz de prueba (emulador),
niveles de seguridad Software (0), propósito fuera de Sign /
AttestKey en `teeEnforced`, y reto distinto al esperado. La lista de
revocación de Google (`attestation/status`) queda fuera de alcance
offline: hueco conocido y documentado, no fingido. La llave se
regenera por instalación (el Keystore se borra al desinstalar).

En build-time, el veredicto es sobre el *build* (identidad del APK
final), no sobre el dispositivo que correrá la app: lo que se liga
en build-time es el *requisito* de la puerta (etiqueta fija
`nexora-shield/strong-gate/v1` en el `info` del HKDF, constante
4102), no un valor fresco del veredicto. El binding por valor — el
hash de la evidencia como ingrediente de la derivación — solo es
posible en el re-seal del primer arranque: el runtime re-sella bajo
una llave de dispositivo y liga la evidencia como AAD
(`nexora-shield/rewrap-evidence/v1`); si la evidencia rota, el
marcador lo detecta (`NEXORA_REWRAP_RECOVERED:evidence-rotated`) y
recupera por el camino diseñado. Un atacante que parchee el flag
"evidencia presente" sin la evidencia real no abre el sello ligado
por valor; la puerta en build-time sola es separación de dominio +
fail-closed, no anti-parche por valor.

### 8.4 Veredicto cacheado firmado (opt-in, complemento, no sustituto)

El plan lo propone como opción (c) sin elegir, y Pedro no lo eligió
explícitamente: queda como mecanismo opt-in, **apagado por
defecto**, TTL 24 h por defecto y configurable. Caducado ⇒ fallback
a denegar o a la atestación local de clave. Nunca activado sin
elección del usuario.

- Canónico de 54 bytes: `NXCV1 || challenge (32) ||
  issued_at i64 BE || expires_at i64 BE || strong 0x01`. El
  servidor firma exactamente esos 54 bytes con ECDSA P-256/SHA-256,
  firma cruda de 64 bytes `r || s`.
- El verificador (`crates/shield-attestation/src/cached_verdict.rs`,
  reusa el `ecdsa_verify` de la atestación local, cero dependencias
  nuevas) comprueba en orden: pin SHA-256 del SPKI (la clave del
  servidor se fija por hash en la imagen, nunca en el repo), solo
  P-256, layout canónico + flag STRONG, binding dispositivo/app (el
  reto debe ser SHA-256(ANDROID_ID || packageName ||
  `nexora-shield/cached-verdict/v1`) — dominio distinto al de la
  atestación local, así un veredicto no se puede reproducir como
  atestación local ni viceversa), ventana de validez y tope TTL.
  En éxito devuelve el binding = SHA-256(canónico) para el slot
  de la puerta.
- El stub lo lee de `nexora-shield-cached-verdict/` bajo
  `getFilesDir()` (`spki.der`, `verdict.bin`, `signature.bin`),
  solo con el flag 4103 y sin evidencia ya registrada; cualquier
  fallo se traga como `"cached verdict unavailable"`.

Consecuencia honesta: la ventana es el TTL — un dispositivo que se
compromete después del veredicto sigue siendo de confianza hasta
que caduca; y el cache debe estar ligado a dispositivo+app y
firmado por el servidor, o un atacante lo copia a otro dispositivo.
Es un complemento, no un sustituto.

### 8.5 Señales de emulador fusionadas en el RASP

El colector JNI llena los 6 campos de `EmulatorObservation`
(`/dev/qemu_pipe` o `/dev/socket/qemud`, `Build.HARDWARE` con
ranchu/goldfish/qemu, menos de 3 sensores, telefonía ausente; sin
dependencias nuevas). Puntuación del emulador: 14 (genérico 2 +
dispositivo 12, Observed → Continue) a 62 (+ qemu 36 + hipervisor
12, High → `RequireReverification` bajo la política por defecto).
Las señales son fusión para el RASP, **nunca la puerta por sí
solas**: todas las señales locales son falseables por renombre
(un emulador que se hace pasar por un Pixel pasa las señales; no
pasa STRONG y no pasa la atestación de llave local, cuya cadena es
de raíz de prueba). La puerta es el veredicto + la cadena de
hardware.

Phase O es seguro: su arranque protegido usa `--profile standard
--enable-control data-protection`, y para Standard `RaspRuntime` no
es obligatorio, así que el modo efectivo queda topado en
`ReportOnly` y el arranque continúa, con el nivel de riesgo
registrado en la palabra de estado.

### 8.6 Límites honestos (qué se verifica en CI y qué no)

- **El camino STRONG positivo no se verifica en CI**: el emulador
  nunca da STRONG (como mucho `MEETS_DEVICE_INTEGRITY` con Play
  Store, nunca el nivel por hardware). En CI se verifican el camino
  fail-closed (emulador ⇒ rechazado) y el cableado; el camino
  positivo exige un teléfono real con Play (el de Pedro o un
  dispositivo de pruebas). El plan lo dice así: no se finge una
  verificación que no existe.
- **Ni siquiera tras la ronda 11, root + volcado de memoria en el
  momento justo dejan de poder extraer el contenido descifrado.**
  Las fases suben mucho el coste y el tiempo, no la imposibilidad.
- El veredicto de build-time atesta el build, no el dispositivo
  que correrá la app (ver §8.3): el binding por valor vive en el
  re-seal del primer arranque, no en la derivación de build-time.

### 8.7 Constantes de imagen y variables de entorno

| Slot | Tipo | Contenido |
|---|---|---|
| 4100 | I64 | Número de proyecto de Cloud (`0` = ninguno) |
| 4101 | Bool | Atestación activada |
| 4102 | Bool | Puerta STRONG activa (Hardened/Maximum + atestación) |
| 4103 | Bool | Veredicto cacheado activado |
| 4104–4107 | 4× u64 LE | Pin SHA-256 del SPKI de la clave del servidor |
| 4108 | I64 | TTL máximo del veredicto cacheado en segundos (`0` = 24 h por defecto) |

Los seis slots del veredicto cacheado se escriben siempre (flag
`false` + pin cero + TTL `0` cuando está apagado), y los tres de
atestación también, así la forma del stub es uniforme y las
imágenes pre-cableado se leen como deshabilitadas.

| Variable de entorno | Valores | Malformado |
|---|---|---|
| `NEXORA_SHIELD_CLOUD_PROJECT_NUMBER` | entero no negativo | fail closed |
| `NEXORA_SHIELD_CACHED_VERDICT` | `1`/`true` o `0`/`false` | fail closed |
| `NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN` | 64 caracteres hex | fail closed |
| `NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS` | entero de segundos | fail closed |

Resolución en todos los casos: override explícito del material >
variable de entorno > valor por defecto. Activar el veredicto
cacheado sin pin falla cerrado.

### 8.8 Estado de verificación (ronda 11, fase D)

Tareas 1–5 completas y pusheadas en
`feat/phase-o1-orchestrator-contracts`; esta sección es la tarea 6
(documentación). Suite **996 passed / 1 failed / 1 ignored en 89
binarios** (el único fallo es el flake documentado
`content_poison`, que pasa en solitario);
`attestation_e2e` **5/5**, `executor_e2e` **4/4**,
`verify_step0q` **VERIFY_DONE**. Phase O sobre el head de D5
(run 48506326902): **5/6 en verde**, solo el paso 11 en rojo,
esperado por Bloqueo 3 (Maximum protect del APK VPN real, proceso
`:vpn`). Heads: D1 `3ef43916`, D2 `9a5e8022`, D3 `3a681fbd`, D4
`ea5a0de1` + fix `5b87200b`, D5 `4f3fc524`. Sin merge a main. El
número de proyecto de Cloud sigue pendiente de Pedro.

Fallo preexistente documentado (no de la fase D, para su propio
diagnóstico): `universal_fixture_e2e` 0/1 — el protect Hardened vía
`protect_production_apk` deja fuera
`lib/arm64-v8a/libfixture.so` del APK de salida; un `protected.apk`
producido antes de D5 carece de la misma entrada.
