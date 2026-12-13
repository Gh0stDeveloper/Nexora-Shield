# Catálogo del cliente (contrato JSON)

## 1. Objetivo

El catálogo es el documento de datos que describe el producto de
protección tal como existe hoy: los 18 módulos, los 4 presets, las
4 respuestas configurables y los 3 modos de validación. Lo emite el
protector (`shield-core::client_catalog_json`), lo servirá el
servidor de la Fase 3 y lo consumirá la app cliente de la Fase 4.
El mismo contrato incluye la matriz de compatibilidad
(sección 10), la API de validación de selección (sección 11) y
el resultado legible de proteger (sección 12), con su CLI.

La app cliente será una **aplicación nativa Android, casi todo C++
con el mínimo indispensable de Kotlin** (no un panel web). Por eso
el contrato es deliberadamente simple y estable:

- Campos simples: strings, números, booleanos y listas de eso.
- Todo enum viaja como string estable (`"close"`, `"mixed"`,
  `"obfuscation"`), nunca como ordinal ni como tipo de Rust/Kotlin.
- Forma fija por versión: un campo que no aplica vale `null`,
  `false` o `[]`, nunca está ausente. Un parser C++ puede asumir
  una única forma por `schema_version`.
- Emisión determinista: el mismo registro produce los mismos bytes,
  así el servidor puede cachearlo y compararlo.

El catálogo se **deriva** del registro de módulos
(`crates/shield-core/src/modules.rs`), de `preset_modules()` y de
`default_response_for()`. No hay una segunda copia de los hechos:
lo que el cliente muestra es lo que un build selecciona.

Dos reglas que el catálogo nunca rompe:

- **Sin precios.** El modelo de cobro no está decidido; ningún
  campo de precio, plan de pago o suscripción existe en el
  catálogo.
- **Sin número de proyecto de Google Cloud.** A1 exige el número
  del propio usuario que protege; sin él A1 queda registrado como
  no aplicado con ese motivo exacto. El catálogo declara el
  requisito (`requires_cloud_project_number`) y nunca transporta
  un número.

## 2. Versionado

`schema_version` (hoy `4`; la 2 añade `compatibility_rules`, la matriz de compatibilidad como datos, sección 10; la 3 añade a esa matriz el aviso multiproceso y el error direct-boot, Bloqueo 3; la 4 convierte ese error en el aviso `direct_boot_aware_neutralized`) identifica la forma exacta del
documento. Sube ante cualquier cambio incompatible (campo retirado
o renombrado, string de enum cambiado, semántica cambiada) y
también ante campos aditivos, para que el cliente nativo fije la
forma exacta contra la que fue compilado. Los ids de módulo
(`o1`…`a2`), preset, respuesta y modo de validación no cambian de
ortografía dentro de una versión.

## 3. Estructura

```json
{
  "schema_version": 4,
  "modules": [ … 18 tarjetas, en orden de registro … ],
  "presets": [ … standard, hardened, maximum, custom … ],
  "responses": [ … close, degrade, notify, log-only … ],
  "validation_modes": [ … local, mixed, online … ],
  "compatibility_rules": [ … la matriz de compatibilidad como datos … ]
}
```

## 4. Módulo (`modules[]`)

| Campo | Tipo | Semántica |
|---|---|---|
| `id` | string | Id estable (`o1`…`a2`): el que se escribe en el perfil y se registra en `guard.v1`. |
| `kind` | string | Familia: `obfuscation`, `virtualization`, `rasp`, `memory`, `attestation`. |
| `name` | string | Nombre visible en palabras simples. |
| `description` | string | Qué hace, en palabras simples. |
| `limits` | string | Qué **no** hace: los límites honestos. Siempre presente, nunca vacío. La app debe mostrarlo junto a la descripción, no esconderlo. |
| `cost` | string | Coste cualitativo (tamaño/rendimiento). Sin cifras inventadas. |
| `requires` | string | Qué necesita, en palabras. La forma estructurada es `requirements`. |
| `incompatible_with` | string | Con qué no combina, en palabras. La forma estructurada es `incompatible_module_ids`. |
| `incompatible_module_ids` | string[] | Módulos con los que no puede cubrir la misma función (solo O3/V1). |
| `signal_only` | bool | `true` solo en R4/R5: su señal sola nunca bloquea, aunque se configure `close`/`degrade`; solo participa en un bloqueo combinado con una señal grave de otro módulo. |
| `response_configurable` | bool | Si configurar una respuesta cambia el comportamiento en ejecución (R1–R7, M1, M2, M4). Si es `false`, la app **no** debe ofrecer selector de respuesta: una respuesta configurada se registra en `guard.v1` pero es inerte, y el protector avisa de ello. |
| `allowed_responses` | string[] | Respuestas que la app puede ofrecer. Las cuatro si es configurable; solo `log-only` si no. |
| `module_version` | número | Versión de comportamiento registrada en `guard.v1` (hoy 2 en los 18). |
| `presets_included` | string[] | Presets que incluyen el módulo por defecto, en orden de preset. Derivado de `preset_modules()`. |
| `default_response_by_preset` | objeto | Respuesta por defecto bajo cada preset (`standard`/`hardened`/`maximum`/`custom`). Derivada de `default_response_for()`; vale también para un preset que no incluye el módulo (el defecto si el usuario lo añade ahí). |
| `requirements` | objeto | Requisitos estructurados (sección 5). |

Nota sobre M3: su `allowed_responses` es solo `log-only` y
`response_configurable` es `false` porque el borrado de material
es incondicional y ningún código en ejecución lee su respuesta.
Su respuesta por defecto registrada sigue la regla de familia de
defensa (`notify`, `close` en Maximum) y es inerte en ambos casos;
`default_response_by_preset` lo refleja tal cual, sin maquillarlo.

## 5. Requisitos estructurados (`modules[].requirements`)

| Campo | Tipo | Semántica |
|---|---|---|
| `min_sdk` | número o `null` | Suelo de API Android propio del módulo (O4: 28). `null` = no añade ninguno sobre el del preset. |
| `requires_guard_bound` | bool | Solo se aplica si el manifiesto firmado `guard.v1` está vinculado al build; sin él queda registrado como no aplicado con ese motivo. |
| `requires_data_protection` | bool | La etapa data-protection debe estar activa (O4: su llave sale de ese schedule). |
| `requires_internet` | bool | No puede hacer su trabajo sin internet (verificación A1). A2 encola sin internet, por eso es `false` ahí aunque la entrega necesite red. |
| `requires_server_transport` | bool | El efecto completo necesita el transporte del servidor de la Fase 3, que aún no existe (veredicto A1, entrega A2). Los ganchos del cliente existen; nada se finge. |
| `requires_cloud_project_number` | bool | Solo A1. Sin el número de proyecto de Google Cloud del usuario, A1 no se aplica y el motivo queda registrado. |
| `validation_modes` | string[] | Modos en los que el módulo puede aplicarse; `[]` = cualquiera (A1: `mixed`, `online`). |
| `profile_keys` | string[] | Claves del perfil que el módulo lee además de su entrada en `modules:` (`o3-functions`, `v1-functions`, `o4-assets`, `o4-exclude`, `m1-interval-seconds`, `m2-interval-seconds`, `validation`, `attestation`). |
| `function_list_required` | bool | No se aplica a nada hasta marcar funciones (V1). O3 también lee lista, pero Maximum aplana elegibles sin ella: `false`. |
| `interval` | objeto o `null` | Contrato de intervalo periódico (M1, M2): `profile_key`, `default_seconds`, `min_seconds`, `max_seconds`. Fuera de rango el perfil se rechaza con el rango exacto, nunca se recorta en silencio al proteger. |
| `max_asset_bytes` | número o `null` | Contrato O4: tamaño máximo de asset cifrable (1 MiB). |
| `no_native_libraries` | bool | Contrato O4: sin librerías nativas propias (`lib/`). |
| `direct_asset_manager_open_only` | bool | Contrato O4: solo lectura con `AssetManager.open` directo. |
| `vm_max_registers` | número o `null` | Contrato V1: registros máximos del tier VM nativo de enteros (128). |
| `vm_max_instructions` | número o `null` | Contrato V1: instrucciones máximas (4096). |
| `vm_max_int_parameters` | número o `null` | Contrato V1: parámetros `int` máximos (16). |

Lo que no se puede cifrar/virtualizar/aplicar queda registrado
como no aplicado con su motivo exacto en la evidencia del build;
el catálogo describe el contrato, la evidencia dice qué pasó en
cada corrida.

## 6. Preset (`presets[]`)

| Campo | Tipo | Semántica |
|---|---|---|
| `id` | string | `standard`, `hardened`, `maximum`, `custom`. |
| `name` | string | Nombre visible. |
| `description` | string | Qué incluye y por qué. |
| `audience` | string | Para quién es. |
| `response_summary` | string | Qué respuesta usa cuando salta una señal, en palabras. Los valores por módulo van en `modules[].default_response`. |
| `warnings` | string[] | Advertencias honestas que el usuario debe ver antes de elegirlo (p. ej. Maximum deniega el arranque si el archivo frida-server está presente en el dispositivo). |
| `min_sdk` | número | Suelo de API que impone la etapa data-protection del preset (Standard/Custom 24; Hardened/Maximum 26, cargador en memoria; en API 24–25 esos builds fallan cerrados con ese motivo). |
| `attestation_on_by_default` | bool | Derivado del conjunto de módulos: `false` en los cuatro presets. La atestación viene apagada siempre por defecto. |
| `validation_mode_default` | string | Modo con el que arranca un build si el usuario no elige otro: `local`. |
| `modules` | objeto[] | Módulos incluidos por defecto, en orden de registro, cada uno `{id, default_response}` derivado de `preset_modules()` y `default_response_for()`. Custom: lista vacía, parte de nada. |

Maximum fija `close` en todos los módulos de defensa que incluye:
una respuesta más suave configurada a mano se sobrescribe. Eso es
parte de la definición del preset, no un ajuste.

## 7. Respuesta (`responses[]`)

`{id, name, description}` con ids estables `close`, `degrade`,
`notify`, `log-only`, de más fuerte a más suave. La descripción
dice lo que el runtime hace de verdad: `close` deniega la
operación protegida y envenena la derivación de contenido, y solo
M4 ante una señal grave borra el material de llave y cierra el
proceso; `notify` registra y deja seguir en los módulos de
detección, pero en M4 degrada.

## 8. Modo de validación (`validation_modes[]`)

`{id, name, description}` con ids estables `local`, `mixed`,
`online`:

- `local`: solo comprobaciones en el dispositivo; es el defecto.
  A1 no verifica nada y queda no aplicado si se selecciona.
- `mixed`: funciona sin internet con comprobaciones locales y
  verifica al reconectar; si el servidor detecta manipulación,
  bloquea. El servidor es Fase 3: hoy la verificación queda
  pendiente.
- `online`: sin veredicto del servidor no arranca (fail-closed).
  El servidor es Fase 3: hoy un build en línea con A1 no arrancará
  hasta que exista el transporte.

## 9. Ejemplo (extracto real)

```json
{
  "schema_version": 4,
  "modules": [
    {
      "id": "o1",
      "kind": "obfuscation",
      "name": "Ofuscación de strings",
      "description": "Los textos del código (URLs, nombres, mensajes) van codificados en el DEX y se reconstruyen solo cuando se usan.",
      "limits": "No es cifrado: la codificación es reversible por quien lea el DEX (sin material de llave en la app), así que un atacante paciente recupera los textos. Solo cubre literales de 4 a 128 unidades UTF-16; el resto queda en claro. No hay caché de descifrado: la misma cadena se reconstruye en claro en memoria cada vez que se usa.",
      "cost": "Tamaño algo mayor; rendimiento casi igual.",
      "requires": "Nada especial. El DEX debe referenciar [C y String.<init>([C)V para el decodificador en línea; si no, O1 queda registrado como no aplicado con ese motivo.",
      "incompatible_with": "Nada.",
      "incompatible_module_ids": [],
      "signal_only": false,
      "response_configurable": false,
      "allowed_responses": ["log-only"],
      "module_version": 2,
      "presets_included": ["standard", "hardened", "maximum"],
      "default_response_by_preset": {
        "standard": "log-only",
        "hardened": "log-only",
        "maximum": "log-only",
        "custom": "log-only"
      },
      "requirements": {
        "min_sdk": null,
        "requires_guard_bound": false,
        "requires_data_protection": false,
        "requires_internet": false,
        "requires_server_transport": false,
        "requires_cloud_project_number": false,
        "validation_modes": [],
        "profile_keys": [],
        "function_list_required": false,
        "interval": null,
        "max_asset_bytes": null,
        "no_native_libraries": false,
        "direct_asset_manager_open_only": false,
        "vm_max_registers": null,
        "vm_max_instructions": null,
        "vm_max_int_parameters": null
      }
    }
  ]
}
```

## 10. Matriz de compatibilidad (`compatibility_rules[]`)

La matriz completa — 18 módulos × 4 presets × respuestas
configurables × 3 modos de validación — viaja como datos
declarativos para que la app muestre incompatibilidades sin
reimplementar reglas. Cada regla:

| Campo | Tipo | Semántica |
|---|---|---|
| `id` | string | Código estable de la regla. Los hallazgos de la API de validación (sección 11) lo llevan como `code`. |
| `severity` | string | `error`: la combinación se rechaza antes de proteger. `warning`: se permite y queda registrada con su consecuencia exacta; nada inerte o engañoso pasa en silencio. |
| `module_ids` | string[] | Módulos que la regla involucra (`[]` = selección entera). |
| `condition` | string | Condición estable que nombra cuándo salta la regla. Es ayuda de presentación/pre-aviso, no un lenguaje de evaluación. |
| `description` | string | Qué significa, en palabras simples, para mostrar al usuario. |

Criterio de severidad: `error` solo para lo que no se puede
honrar tal como está escrito (O3 y V1 sobre la misma función,
nombres de función o rutas de asset mal formados, intervalos
fuera de rango incluido un 0 explícito, un asset nombrado que
ya se sabe que no puede sellarse). Todo lo demás legítimo pero
inerte o engañoso es `warning`: O3 sin lista fuera de Maximum,
O4 sin verificar su contrato o con un bloqueo conocido,
respuesta en módulo no configurable o apagado, respuesta suave
bajo Maximum (se sobrescribe a `close`), modo mixed/online sin
A1, A2 encolando en local hasta la Fase 3, opt-in de veredicto
en caché sin A1 o en local, R7 previniendo con cualquier
respuesta, M3 desactivado con el borrado incondicional,
selección vacía, módulos que exigen guard vinculado sin él,
`android:directBootAware="true"` neutralizado a `"false"`.

Desactivar un módulo del preset — también bajo Maximum — es
`warning`, no `error`: cada método es opción del usuario y
Maximum+STRONG fija las respuestas, no la membresía. El build
conserva el nombre del preset pero ya no coincide con él, y
eso queda registrado nombrando el módulo.

La evaluación exacta **no** vive en estos datos: varias reglas
dependen de los defectos del preset, del contenido de las
listas o de hechos del APK (minSdk, `lib/`, assets elegibles,
guard vinculado, número de proyecto Cloud configurado, procesos
declarados y `directBootAware` del manifiesto). La
única fuente de verdad de la evaluación es la API de
validación de la sección 11, en el servidor; la app muestra
reglas y hallazgos, nunca su propio veredicto.

Multiproceso (Bloqueo 3): una app que declara procesos
secundarios con `android:process` en un componente (service,
receiver, activity — p. ej. un servicio VPN en `:vpn`) se
soporta con un provider del guard por proceso y la decisión
completa en cada uno, la estrictura de Maximum incluida
también en `:vpn`; la regla `multiprocess_guard_per_process`
avisa del coste (verificación por proceso, cola de A2 por
proceso). `android:process` en `<application>` o en un
`<provider>` propio se sigue rechazando al proteger con su
motivo exacto.

Direct boot: `android:directBootAware="true"` booleano ya no
rechaza el build ni se permite tal cual: el protector lo
reescribe a `"false"` en el manifiesto protegido (que
`guard.v1` hashea entero, así que restaurarlo rompe el
inventario firmado). Permitirlo haría arrancar código de la
app antes del desbloqueo, antes que el guard —que no es
direct-boot aware y se difiere hasta el desbloqueo— y con
solo almacenamiento cifrado por dispositivo, cuando las
copias rewrap, los placeholders nativos y las llaves del
Keystore del guard viven en almacenamiento cifrado por
credencial: o el loader falla o el código corre sin decisión
de integridad/RASP, un debilitamiento de Maximum. Un guard
direct-boot aware no lo arregla (su material es CE; solo
podría matar el proceso, rompiendo el componente igual y con
riesgo de bucle de crashes). La neutralización es el
equivalente fail-closed declarativo: nada arranca antes del
desbloqueo y todo arranca normal después, con el guard ya
instalado y Maximum intacto en cada proceso. La regla
`direct_boot_aware_neutralized` avisa nombrando cada
componente afectado (el servidor los lee del manifiesto en
preflight): los servicios de librería que solo declaran el
atributo y se enlazan bajo demanda (descubrimiento de
componentes de ML Kit, invalidación multi-instancia de Room)
funcionan igual tras el desbloqueo; una app que de verdad
necesita trabajar antes del desbloqueo
(`LOCKED_BOOT_COMPLETED`, una alarma/VPN direct-boot) no lo
obtiene de un build protegido. Una codificación no booleana
del atributo (p. ej. una referencia `@bool/…`) sí se rechaza
al proteger: no se puede voltear sin adivinar qué resolvería
Android.

## 11. API de validación de selección (JSON)

La misma validación que el servidor de la Fase 3 usará para
rechazar combinaciones inválidas **antes** de proteger, y que
la app nativa consume como JSON versionado propio
(`schema_version: 3`, independiente del catálogo; la 2 añade a la matriz el aviso multiproceso y el error direct-boot; la 3 convierte ese error en el aviso de neutralización). En Rust:
`shield-core::validate_selection_request` /
`validate_selection_json`.

Petición (forma fija; campo desconocido = rechazo, nada se
adivina):

```json
{
  "schema_version": 3,
  "preset": "custom",
  "validation_mode": "mixed",
  "cached_verdict_opt_in": false,
  "modules": [
    { "id": "a1", "enabled": true, "response": null },
    { "id": "r2", "enabled": true, "response": "degrade" }
  ],
  "o3_functions": [],
  "v1_functions": [],
  "o4_assets": [],
  "o4_exclude": [],
  "m1_interval_seconds": null,
  "m2_interval_seconds": null,
  "context": {
    "control_flow": null,
    "apk_min_sdk": null,
    "has_native_libraries": null,
    "eligible_asset_count": null,
    "guard_bound": null,
    "data_protection": null,
    "cloud_project_configured": null
  }
}
```

- `preset`: `standard`/`hardened`/`maximum`/`custom` (omitido:
  `standard`, como el perfil). `validation_mode`:
  `local`/`mixed`/`online` (omitido: `local`).
- `modules[]`: toggles explícitos sobre el preset; `response`
  es `close`/`degrade`/`notify`/`log-only` o `null` (defecto
  del preset). Módulo repetido o desconocido: rechazo.
- `cached_verdict_opt_in`: opt-in explícito del veredicto en
  caché (regla D4), apagado por defecto. Es complemento con
  caducidad, nunca sustituto; sin A1 o en modo local avisa que
  no tiene efecto.
- `context`: hechos del APK/build cuando se conocen; `null` =
  aún no se sabe y la validación lo dice donde importa (p. ej.
  el contrato de O4 queda "sin verificar"), nunca lo adivina.
  `cloud_project_configured` dice si el número existe; el
  número en sí nunca viaja. Los hechos de proceso (procesos
  secundarios declarados, `directBootAware`) **no** viajan en
  la petición: los lee el servidor del manifiesto del APK en
  preflight, nunca del cliente; un campo así en la petición
  es `malformed_request`.

Respuesta (forma fija):

```json
{
  "schema_version": 3,
  "valid": true,
  "errors": [],
  "warnings": [
    { "code": "a1_mixed_pending_no_server", "module": "a1", "message": "…" }
  ],
  "resolved": {
    "preset": "custom",
    "validation_mode": "mixed",
    "cached_verdict_opt_in": false,
    "modules": [ { "id": "a1", "response": "log-only" } ],
    "o3_functions": [],
    "v1_functions": [],
    "o4_assets": [],
    "o4_exclude": [],
    "m1_interval_seconds": 5,
    "m2_interval_seconds": 15
  }
}
```

- `valid: false` ⇒ `resolved: null` y `errors[]` con **todos**
  los errores (no solo el primero), cada uno con `code`
  estable (el `id` de su regla en la sección 10), `module`
  nombrado o `null`, y `message` exacto.
- `warnings[]` igual, con todo lo inerte o engañoso permitido.
- `resolved` es la selección efectiva: módulos con su
  respuesta efectiva (Maximum ya aplicado), listas ordenadas y
  sin duplicados, modo e intervalos efectivos.
- Petición mal formada: `valid: false` con código estable
  (`malformed_request`, `unsupported_schema_version`,
  `unknown_preset`, `unknown_validation_mode`,
  `unknown_module`, `unknown_response`, `duplicate_module`).

## 12. Resultado de proteger (JSON)

El documento que el servidor de la Fase 3 devolverá junto al
APK protegido y que la app nativa mostrará: qué se pidió, qué
se aplicó **de verdad**, qué no y por qué exacto, y los avisos
de la validación. En Rust:
`shield-core::protection_result` / `protection_result_json`,
con `schema_version: 1` propio (independiente del catálogo y
de la API de validación) y las mismas reglas de forma: campos
simples, enums como strings estables, forma fija con
`null`/`[]` en vez de campos ausentes.

Todo se **deriva** de los registros de la corrida: la
selección resuelta (con sus avisos y códigos), el registro
honesto de aplicación (`ModuleApplication`: `applied` con
versión y respuesta efectiva — las mismas entradas que lleva
`guard.v1` — y `not_applied` con el motivo exacto registrado)
y las tarjetas para los nombres visibles. No hay una segunda
copia de ningún hecho: el resumen por módulo, las listas
`applied`/`not_applied` y los conteos salen de una sola
pasada sobre el registro de módulos.

```json
{
  "schema_version": 1,
  "preset": "maximum",
  "preset_name": "Maximum",
  "validation_mode": "local",
  "validation_mode_name": "Local",
  "cached_verdict_opt_in": false,
  "summary": "Preset Maximum (maximum), validación Local: 10 de 12 módulos seleccionados aplicados, 2 no aplicados. Avisos de validación: 1.",
  "counts": { "selected": 12, "applied": 10, "not_applied": 2, "not_selected": 6 },
  "requested": {
    "modules": [ { "id": "o1", "name": "Ofuscación de strings", "response": "log-only" } ],
    "o3_functions": [],
    "v1_functions": [],
    "o4_assets": [],
    "o4_exclude": [],
    "m1_interval_seconds": 5,
    "m2_interval_seconds": 15
  },
  "warnings": [
    { "code": "v1_without_functions", "module": "v1", "message": "…" }
  ],
  "applied": [
    { "id": "o2", "name": "Ofuscación de nombres", "version": 2, "response": "log-only", "summary": "Aplicado: Ofuscación de nombres (v2, respuesta log-only)." }
  ],
  "not_applied": [
    { "id": "o1", "name": "Ofuscación de strings", "response": "log-only", "reason": "…motivo exacto de la corrida…", "summary": "No aplicado: Ofuscación de strings. Motivo: …" }
  ],
  "modules": [
    { "id": "o1", "name": "Ofuscación de strings", "kind": "obfuscation", "status": "not_applied", "version": null, "response": "log-only", "reason": "…", "summary": "…" }
  ]
}
```

| Campo | Tipo | Semántica |
|---|---|---|
| `preset` / `preset_name` | string | Preset del que partió la selección y su nombre visible (tarjeta). |
| `validation_mode` / `validation_mode_name` | string | Modo con el que salió el build y su nombre visible. |
| `cached_verdict_opt_in` | bool | Opt-in de veredicto en caché tal como quedó cableado (apagado por defecto, complemento con caducidad, nunca sustituto). |
| `summary` | string | Una línea en palabras simples: preset, modo, cuántos de los seleccionados se aplicaron y cuántos avisos hubo. |
| `counts` | objeto | `selected`, `applied`, `not_applied`, `not_selected`. En una corrida real `selected = applied + not_applied` y los tres estados suman los 18 módulos. |
| `requested` | objeto | La selección pedida ya resuelta: módulos con su respuesta efectiva (Maximum ya aplicado), listas `o3/v1/o4` e intervalos efectivos (el defecto si se omitieron). |
| `warnings[]` | objeto[] | Avisos de la validación al resolver, con el mismo `code` estable de la matriz (sección 10), módulo nombrado o `null`, y mensaje exacto. |
| `applied[]` | objeto[] | Módulos que se aplicaron de verdad, en orden de registro: `id`, `name`, `version` de comportamiento y `response` efectiva — el registro de `guard.v1` — más una línea `summary` lista para mostrar. |
| `not_applied[]` | objeto[] | Módulos seleccionados que **no** se aplicaron: `id`, `name`, la `response` que estaba configurada (nunca tuvo efecto), el `reason` exacto que registró la corrida, sin parafrasear, y su línea `summary`. |
| `modules[]` | objeto[] | Los 18 módulos con su `status` en este build (`applied` / `not_applied` / `not_selected`), `kind`, `version` (solo si aplicado, si no `null`), `response` (solo si seleccionado), `reason` (solo si no aplicado) y línea `summary`. La app puede pintar la lista completa sin cruzar nada. |

Un módulo seleccionado que no se aplicó nunca se presenta
como aplicado: su motivo viaja en el documento. Sin campos
de precio y sin número de proyecto de Google Cloud, igual
que el catálogo: si A1 no se aplicó por falta del número, el
motivo lo dice y el número nunca viaja.

CLI (mismos documentos, sin servidor):

- `nexora-shield client-catalog [--output <file>]`: emite el
  catálogo de las secciones 3–10 (stdout, o archivo; `-` es
  stdout).
- `nexora-shield client-validate [request.json|-]`: valida
  una petición de la sección 11 (archivo o stdin), imprime
  el resultado JSON y sale con código `0` si es válida, `2`
  si es inválida (errores y avisos van en el JSON) y `1` en
  error de uso o de lectura.
- `nexora-shield protect … --client-result <file|->`: además
  del APK, emite este resultado derivado de la corrida real
  (con `-`, stdout lleva solo el JSON). Solo en la lane de
  producción: `package-apk`, `--plan-only` y
  `--engine-config` no producen el registro honesto y se
  rechazan en vez de adivinar un resultado.

## 13. Límites del contrato

- El catálogo describe qué se puede elegir y con qué contrato; no
  garantiza que un módulo se aplique a un APK concreto. Eso lo dice
  la evidencia de cada build (`applied` / `not_applied` con motivo
  exacto), nunca el catálogo.
- Con root total no hay prevención absoluta en ningún preset: las
  defensas suben el coste y el tiempo del atacante. Las tarjetas
  lo dicen módulo a módulo en `limits`.
- `guard.v1` sigue siendo un manifiesto firmado en texto plano;
  su posible cifrado es una decisión abierta y este contrato no
  lo presupone.

## 14. Servidor (Fase 3 Grupo 1)

El núcleo del servidor existe (`crates/shield-server`,
contrato completo en `docs/SERVER.md`): sirve este catálogo
(`GET /v1/catalog`), valida selecciones sin proteger
(`POST /v1/validate-selection`, la API de la sección 11),
acepta trabajos (`POST /v1/jobs`), expone su estado honesto
(`GET /v1/jobs/{id}`) y entrega el APK protegido y este
resultado (`GET /v1/jobs/{id}/apk`, `GET /v1/jobs/{id}/result`).
Sin despliegue, sin TLS/autenticación todavía (solo loopback)
y sin precios: el contrato de datos de este documento no
cambia por ello.
