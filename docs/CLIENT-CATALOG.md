# Catálogo del cliente (contrato JSON)

## 1. Objetivo

El catálogo es el documento de datos que describe el producto de
protección tal como existe hoy: los 18 módulos, los 4 presets, las
4 respuestas configurables y los 3 modos de validación. Lo emite el
protector (`shield-core::client_catalog_json`), lo servirá el
servidor de la Fase 3 y lo consumirá la app cliente de la Fase 4.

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

`schema_version` (hoy `1`) identifica la forma exacta del
documento. Sube ante cualquier cambio incompatible (campo retirado
o renombrado, string de enum cambiado, semántica cambiada) y
también ante campos aditivos, para que el cliente nativo fije la
forma exacta contra la que fue compilado. Los ids de módulo
(`o1`…`a2`), preset, respuesta y modo de validación no cambian de
ortografía dentro de una versión.

## 3. Estructura

```json
{
  "schema_version": 1,
  "modules": [ … 18 tarjetas, en orden de registro … ],
  "presets": [ … standard, hardened, maximum, custom … ],
  "responses": [ … close, degrade, notify, log-only … ],
  "validation_modes": [ … local, mixed, online … ]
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
  "schema_version": 1,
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

## 10. Límites del contrato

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
