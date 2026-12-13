# Servidor (Fase 3 Grupo 1: núcleo)

## 1. Qué es y qué no es

El núcleo del servidor que integra, firma y devuelve el APK
protegido + el resultado de la Fase 2: crate
`crates/shield-server` (librería) + binario fino
`nexora-shield-server`. Reutiliza, nunca reimplementa: la API
de validación de selección de la Fase 2
(`validate_selection_request`), el catálogo del cliente, el
contrato JSON de resultado y el pipeline de producción
existente (el mismo lane que `protect` en la CLI).

El cliente futuro es la **aplicación nativa Android, casi todo
C++ con el mínimo de Kotlin** (Fase 4). Por eso la superficie
es JSON de forma fija, enums como strings estables y campos
simples, igual que `docs/CLIENT-CATALOG.md`.

**No es un despliegue.** Nada de esto se ha desplegado a
ningún servidor/VPS. El transporte es HTTP/1.1 mínimo sobre
`std` (no hay framework HTTP en `Cargo.lock` y el Grupo 1 no
añade dependencias pesadas): sin TLS, sin autenticación de
transporte, sin chunked, sin keep-alive. Por eso el bind es
**solo loopback**: un bind no-loopback se rechaza con ese
motivo exacto en vez de servir keystores en claro. Exponerlo
fuera de loopback espera al grupo que añada TLS/autenticación.

Límites honestos del Grupo 1, sin fingir:

- Cola y registros **en memoria**, un trabajo cada vez (proteger
  es pesado y las contraseñas de la opción A viajan por
  variables de entorno por trabajo, que no deben competir con
  otro firmado). Sin base de datos ni persistencia: un reinicio
  pierde la cola y los estados.
- Sin transporte de veredicto de atestación: A1 sigue sin
  aplicarse sin el número de proyecto de Google Cloud del
  usuario (nunca se inventa; el contexto de validación del
  servidor lo dice exactamente) y A2 sigue encolando en el
  proceso de la app. Eso es el Grupo 2.
- Sin binding paquete→email, sin panel de alertas, sin llave
  entregada por servidor, sin nombres finales de licencia.
- **Sin precios ni planes horneados**: la autorización/cuota es
  un gancho (`Authorizer`) cuyo implementador del Grupo 1
  permite todo. Cuando el modelo de cobro se decida, se enchufa
  ahí sin cambiar cola ni API.
- `guard.v1` sigue siendo el manifiesto firmado en texto plano;
  no se cifra. Bloqueo 3 estricto, passthrough nativo API 24–25,
  cifrado .so API 26+, STRONG para gating y Maximum estricto
  quedan intactos: el servidor no toca el runtime.

## 2. Cola de trabajos y estados honestos

`received → validating → protecting → signing → ready`, o
`failed` con el motivo exacto. Cada transición queda en
`history` con su timestamp.

- `received`: aceptado y en cola; aún no se protegió nada.
- `validating`: validación de selección con la **misma API de
  la Fase 2**. Combinación inválida = trabajo `failed` con
  **todos** los errores (código estable, módulo, mensaje) y
  **no se protege nada**.
- `protecting`: el pipeline de producción protege. El pipeline
  actual protege y firma en una corrida monolítica y no expone
  el instante en que empieza la firma, así que este estado
  cubre proteger+firmar con el protector de producción.
- `signing`: firma, o —con el protector de producción— la
  verificación final de la firma con `apksigner`, hecha de
  verdad antes de entregar. La opción C (sin firmar) no entra
  en este estado: no hay firma que verificar. Ningún estado se
  entra de forma teatral.
- `ready`: APK protegido + resultado descargables. Solo se
  llega tras verificar la limpieza (abajo).
- `failed`: motivo exacto en `failure` (`code`, `message` y
  `validation_errors` cuando fue la selección).

Límites duros (configuración, rechazo exacto en el submit con
el límite y el tamaño; nada se trunca): APK ≤ 128 MiB por
defecto, selección JSON ≤ 64 KiB, keystore del cliente ≤ 1 MiB,
cola ≤ 32 trabajos esperando. El resultado caduca a las 24 h
por defecto: los artefactos se borran y la descarga responde
`410 result_expired`.

Limpieza verificable: el APK original vive en el directorio
privado del trabajo (`<work-root>/jobs/<id>`, 0700) solo
durante el trabajo y se borra —con verificación— al terminar,
en éxito y en fallo (en fallo se borra el directorio entero,
salida parcial incluida). Si la limpieza no se puede verificar,
el trabajo **falla** con ese motivo en vez de entregar bajo una
promesa de custodia que no se cumplió. La salida de proteger
nunca va a `/tmp`: un work-root bajo `/tmp` se rechaza.

## 3. Firma A/B/C y custodia del keystore

- **A `client_keystore`** (estándar): el cliente envía su
  keystore + alias + contraseñas con el trabajo. Viven solo en
  memoria del proceso (zeroize al soltar), nunca en disco
  persistente, base de datos ni logs, y se borran con el
  trabajo. El pipeline existente firma con `apksigner`/`keytool`
  externos, que solo aceptan una **ruta de archivo** y
  contraseñas por **variable de entorno**: durante la corrida
  los bytes se exponen por un archivo en tmpfs (0600 en
  directorio 0700, verificado que el montaje es realmente
  tmpfs/ramfs en `/proc/mounts`; **sin fallback a disco** — si
  no hay tmpfs verificado, el trabajo falla con ese motivo) y
  las contraseñas por variables por trabajo. Al terminar la
  corrida, éxito o fallo, ambos se eliminan y la eliminación se
  verifica antes de `ready`. Límite honesto: las páginas tmpfs
  pueden ir a swap si el host hace swap; un despliegue que
  prometa custodia solo-en-memoria debe desactivar swap. No
  existe firmante en proceso en el árbol (sin parser PKCS#12/JKS
  ni firmante RSA/ECDSA de APK en `Cargo.lock`) y no se finge.
- **B `protector_certificate`**: firma con el certificado del
  protector, configurado por el operador (ruta + alias + nombres
  de variables de entorno; nunca valores en configuración ni
  entrada del cliente). Sin configurar, el trabajo falla con
  ese motivo exacto. Las actualizaciones quedan atadas a ese
  certificado; el estado del trabajo lo dice en palabras.
- **C `unsigned`**: entrega sin firmar (el lane `--unsigned`
  existente) para que firme el cliente o Play. El binding de
  contenido sigue la firma del APK de entrada por defecto (con
  el aviso existente en la evidencia) o la huella SHA-256 del
  certificado de Play que el cliente suministre
  (`play_certificate_sha256`).

## 4. Superficie API

Base `/v1`. Errores: `{schema_version, error:{code, message}}`
con códigos estables. Sin campos de precio/plan en ningún
documento.

| Operación | Respuesta |
|---|---|
| `GET /v1/health` | `200 {schema_version, status:"ok"}` |
| `GET /v1/catalog` | `200` catálogo del cliente (Fase 2, `docs/CLIENT-CATALOG.md`) |
| `POST /v1/validate-selection` | cuerpo = petición de selección §11; `200` si válida, `422` si no; cuerpo = resultado JSON de la Fase 2 en ambos casos |
| `POST /v1/jobs` | `202 {schema_version, job_id, state:"received"}` o rechazo exacto |
| `GET /v1/jobs/{id}` | `200` estado del trabajo (abajo); `404 unknown_job` |
| `GET /v1/jobs/{id}/apk` | `200` APK protegido; `409 job_not_ready`; `410 result_expired` |
| `GET /v1/jobs/{id}/result` | `200` resultado JSON de la Fase 2 (§12); mismos errores |

El id de trabajo son 128 bits aleatorios en hex: en el Grupo 1
(sin autenticación de transporte, solo loopback) actúa como
capacidad, así que es inadivinable; si no se puede leer
aleatoriedad del SO, el submit se rechaza en vez de acuñar un
id predecible.

### Submit (`POST /v1/jobs`)

Un solo documento JSON de forma fija (campo desconocido =
rechazo), APK y keystore en base64 —simple para un cliente C++,
sin parser multipart que equivocar; el coste es ~33% de tamaño,
acotado por los límites—:

```json
{
  "schema_version": 1,
  "selection": { "schema_version": 1, "preset": "standard" },
  "signing": { "option": "unsigned" },
  "apk_base64": "…",
  "client_ref": null
}
```

`signing` según la opción (campo que no pertenece a la opción
= rechazo, nunca se ignora):

- A: `{"option":"client_keystore","alias":"…","keystore_base64":"…","keystore_password":"…","key_password":null}`
- B: `{"option":"protector_certificate"}`
- C: `{"option":"unsigned","play_certificate_sha256":null}`

Rechazos del submit (nada se almacena): `413 apk_too_large` /
`selection_too_large` / `keystore_too_large` /
`request_too_large` con límite y tamaño exactos; `400` con el
código de la Fase 2 si la selección está mal formada
(`malformed_request`, `unknown_preset`, …); `403
authorization_denied` con el motivo exacto del gancho; `429
queue_full`. La validez de la **combinación** no se decide en
el submit: es el estado `validating` del trabajo.

### Estado (`GET /v1/jobs/{id}`)

Forma fija (`schema_version: 1` propio; lo que no aplica vale
`null`/`false`/`[]`):

```json
{
  "schema_version": 1,
  "job_id": "…32 hex…",
  "state": "ready",
  "state_name": "Listo",
  "preset": "standard",
  "validation_mode": "local",
  "signing_option": "client_keystore",
  "signed": true,
  "signing_note": "Firmado con tu keystore original: …",
  "apk_bytes": 123456,
  "created_at_unix": 0,
  "updated_at_unix": 0,
  "history": [ { "state": "received", "at_unix": 0 } ],
  "failure": null,
  "result_available": true,
  "result_expired": false
}
```

`signed` es `null` hasta `ready` (nunca se adivina antes).
`failure` lleva `code`, `message` exacto y
`validation_errors[]` con la forma de la Fase 2. El reporte
descargable es exactamente el contrato de resultado de la
Fase 2 (`docs/CLIENT-CATALOG.md` §12): qué se aplicó de verdad,
qué no y por qué.

## 5. Ejecutar en local (sin despliegue)

```text
nexora-shield-server --work-root <dir> [--bind 127.0.0.1:8787]
  [--tmpfs-root /dev/shm] [--max-apk-mib 128]
  [--zipalign <path>] [--apksigner <path>]
  [--protector-keystore <file> --protector-alias <name>
   --protector-ks-pass-env <var> [--protector-key-pass-env <var>]]
```

El protector de producción necesita el mismo entorno de
herramientas que la CLI (JDK, SDK/build-tools, NDK,
`NEXORA_SHIELD_NATIVE_SOURCE`, `NEXORA_SHIELD_SMALI_DIR`); sin
él, el trabajo falla con el motivo exacto del pipeline, nunca
con un resultado fingido. El opt-in de veredicto en caché sigue
sin cablearse del cliente al executor (límite ya registrado en
la Fase 2): se valida y se avisa, y el resultado dice lo que se
cableó de verdad.
