# Servidor (Fase 3: Grupo 1 núcleo + Grupo 2 validación en línea + Grupo 3 cierre + grupo de endurecimiento para despliegue)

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
ningún servidor/VPS: el grupo de endurecimiento (§7) deja el
servidor listo para desplegar —TLS nativo o reverse proxy,
autenticación por token, rate limits, persistencia y llave
entregada por servidor— y el bundle en
`crates/shield-server/deploy/` está preparado, **no
ejecutado**. Dónde y con qué dominio se despliega es decisión
explícita de Pedro (§8). El transporte sigue siendo HTTP/1.1
mínimo (sin chunked, sin keep-alive, una petición por
conexión) y el texto plano sigue siendo **solo loopback**:
fuera de loopback solo se sirve con TLS y token de operador,
o no se sirve.

Límites honestos del Grupo 1, sin fingir:

- Un trabajo cada vez (proteger es pesado y las contraseñas de
  la opción A viajan por variables de entorno por trabajo, que
  no deben competir con otro firmado). Registros, registro
  paquete→correo, alertas y registro de llaves **persisten**
  en snapshot atómico (§7.3); los payloads pendientes y la
  custodia del keystore siguen solo en memoria, así que un
  trabajo en cola/en curso al reiniciar falla exacto como
  `server_restarted` en vez de reanudarse.
- Grupo 2 añade el lado servidor de la validación en línea
  (§6): transporte de veredicto A1 detrás de una costura de
  verificador de Google, ingesta A2 con esquema estricto,
  registro paquete→correo y panel de alertas (datos/API).
  La llave entregada por servidor llega en §7.4; los nombres
  finales de licencia siguen sin decidir.
- **Sin precios ni planes horneados**: la autorización/cuota es
  un gancho (`Authorizer`) cuyo implementador del Grupo 1
  permite todo. Cuando el modelo de cobro se decida, se enchufa
  ahí sin cambiar cola ni API.
- `guard.v1` sigue siendo el manifiesto firmado en texto plano;
  no se cifra. Bloqueo 3 (multiproceso VPN soportado con un
  provider del guard por proceso, sin bajar la estrictura de
  Maximum; `directBootAware="true"` booleano se neutraliza a
  `"false"` en el manifiesto protegido, con aviso que nombra
  cada componente — nada arranca antes del desbloqueo y
  Maximum no se baja), passthrough
  nativo API 24–25, cifrado .so API 26+, STRONG para gating y
  Maximum estricto quedan intactos: el servidor no toca el
  runtime, solo lee los hechos de proceso del manifiesto del
  APK en preflight para la validación (nunca del cliente).

## 2. Cola de trabajos y estados honestos

`received → validating → protecting → signing → ready`, o
`failed` con el motivo exacto. Cada transición queda en
`history` con su timestamp.

- `received`: aceptado y en cola; aún no se protegió nada.
- `validating`: validación de selección con la **misma API de
  la Fase 2**. Combinación inválida = trabajo `failed` con
  **todos** los errores (código estable, módulo, mensaje) y
  **no se protege nada**. En preflight el servidor lee del
  manifiesto del APK subido los hechos de proceso (procesos
  secundarios declarados, `directBootAware`) y los pasa a la
  validación: nunca vienen del cliente. Un manifiesto
  ilegible deja los hechos desconocidos y el protector falla
  cerrado después, como antes.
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
| `POST /v1/packages/bind` | `201`/`200` registro paquete→correo (§6) |
| `GET /v1/packages?owner_email=…` | `200` paquetes del dueño |
| `GET /v1/packages/{paquete}` | `200` un registro; `404 unknown_package` |
| `POST /v1/attestation/verify` | veredicto A1 (§6); `503` no-configurado exacto |
| `POST /v1/threat-reports` | `202` lote A2 aceptado; rechazo exacto si viola el esquema |
| `GET /v1/alerts?owner_email=…[&package_name=…][&limit=…]` | panel de alertas del dueño (§6) |
| `POST /v1/keys/apps` | registrar app para llave por servidor / política (§7.4, operador) |
| `GET /v1/keys/apps/{paquete}` | política + versiones, sin material de llave (operador) |
| `POST /v1/keys/apps/{paquete}/rotate` | nueva versión maestra (operador) |
| `POST /v1/keys/apps/{paquete}/revoke-version` | revocar una versión (operador) |
| `POST /v1/keys/devices/revoke` / `unrevoke` | revocar/liberar pin de dispositivo (operador) |
| `POST /v1/keys/deliver` | llave por dispositivo envuelta, gate de atestación (§7.4, dispositivo) |

El id de trabajo son 128 bits aleatorios en hex e inadivinable;
si no se puede leer aleatoriedad del SO, el submit se rechaza en
vez de acuñar un id predecible. Ya no actúa como única
capacidad: con tokens configurados, cada ruta exige su scope
(§7.2).

### Submit (`POST /v1/jobs`)

Un solo documento JSON de forma fija (campo desconocido =
rechazo), APK y keystore en base64 —simple para un cliente C++,
sin parser multipart que equivocar; el coste es ~33% de tamaño,
acotado por los límites—:

```json
{
  "schema_version": 1,
  "selection": { "schema_version": 3, "preset": "standard" },
  "signing": { "option": "unsigned" },
  "apk_base64": "…",
  "client_ref": null,
  "binding": { "package_name": "com.example.app", "owner_email": "dueno@example.com" }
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
  [--cloud-project-number <n>]
  [--tls-cert <pem> --tls-key <pem> | --behind-reverse-proxy]
  [--operator-token-env <var>] [--device-token-env <var>]
  [--require-auth] [--key-master-env <var>] [--no-persistence]
nexora-shield-server gen-token       # token de 256 bits
nexora-shield-server gen-master-key  # KEK de 256 bits (base64)
```

El protector de producción necesita el mismo entorno de
herramientas que la CLI (JDK, SDK/build-tools, NDK,
`NEXORA_SHIELD_NATIVE_SOURCE`, `NEXORA_SHIELD_SMALI_DIR`); sin
él, el trabajo falla con el motivo exacto del pipeline, nunca
con un resultado fingido. El opt-in de veredicto en caché sigue
sin cablearse del cliente al executor (límite ya registrado en
la Fase 2): se valida y se avisa, y el resultado dice lo que se
cableó de verdad.

## 6. Validación en línea (Grupo 2): A1, A2, registro y panel

### Registro paquete→correo del dueño

Al proteger con `binding` en el submit, el paquete queda
ligado al correo del dueño **solo cuando el trabajo llega a
`ready`** (un trabajo fallido no liga nada; una colisión de
propiedad se rechaza ya en el submit, antes de proteger).
También se puede ligar directo con `POST /v1/packages/bind`
(`package_name`, `owner_email`, `validation_mode`,
`a1_selected`, `a2_selected`). El registro guarda el modo de
validación elegido por quien protege y si A1/A2 fueron
seleccionados: la validación A1 y las alertas A2 se resuelven
contra ese registro, nunca contra afirmaciones del cliente.

**Decisiones abiertas (identidad, recuperación si se pierde
el correo, transferencia entre dueños):** aún no decididas.
La opción por defecto implementada es reversible y no se
presenta como cerrada: un paquete se liga a exactamente un
correo; re-ligar al mismo correo actualiza el registro;
ligar a un correo distinto se rechaza con
`409 package_already_bound` y el registro queda intacto (no
hay transferencia silenciosa). **No se envía ningún correo**:
la verificación de correo es un gancho (`EmailVerifier`) cuyo
implementador enviado registra `unverified` con el motivo
exacto (sin proveedor configurado); en tests un doble marca
`verified`. La forma del correo se valida, la propiedad no se
asume de la forma.

### A1 — transporte de veredicto Play Integrity

`POST /v1/attestation/verify` con `{package_name,
integrity_token}`. El token es opaco: nunca se registra en
logs ni se devuelve. Respuestas de forma fija: `applied`,
`outcome`, `reason_code`, `message` exacto, `boot_decision`
(la misma decisión que el núcleo cliente de la Fase 1) y
`strong_integrity` cuando verifica.

- A1 no seleccionado o modo **local**: `200`
  `not_applied_a1_not_selected` / `not_applied_local_mode`;
  no se pregunta nada a nadie.
- Modo mixto/en-línea **sin número de proyecto Cloud
  configurado por el operador**: `503 not_configured` con el
  motivo exacto (`cloud_project_not_configured`). El número
  es del usuario que protege, **nunca se inventa**; sin él A1
  sigue no aplicado. En mixto la app corre con verificación
  pendiente (`allow_pending_verification`); en línea no
  arranca (`deny_online_without_verdict`, fail-closed).
- Número configurado pero **sin transporte verificador de
  Google enchufado**: `503 not_configured`
  (`google_verifier_not_configured`), mismo trato. Límite
  honesto: el cliente HTTPS real contra Google no está
  construido en este grupo (no hay cliente HTTP en
  `Cargo.lock` ni credenciales que custodiar);
  `GoogleIntegrityVerifier` es la costura, probada con un
  doble sin red ni credenciales reales. El binario acepta
  `--cloud-project-number` (también cablea el slot 4100 del
  build por el contrato de entorno existente; el número
  nunca se imprime ni se devuelve) pero sigue sin verificador,
  así que A1 responde no-configurado hasta que exista ese
  transporte.
- Con verificador: `verified` (con `strong_integrity`
  independiente; STRONG es otro mecanismo y no se confunde),
  `manipulation` (bloqueo), `rejected` (token inválido,
  paquete del veredicto distinto al registrado, con código
  exacto) o `expired` (veredicto caducado: no cuenta, el
  arranque sigue el modo). El contexto de validación al
  proteger refleja la configuración del operador
  (`cloud_project_configured`), nunca una afirmación del
  cliente. Atestación apagada por defecto y veredicto en
  caché solo opt-in explícito (D4) quedan intactos.

### A2 — ingesta de reportes anonimizados

`POST /v1/threat-reports` con `{package_name, events[]}`:
exactamente el esquema de la Fase 1 por evento (`kind` de la
lista del panel, `occurred_at_unix_ms`, `app_version_code`,
`device_fingerprint` huella SHA-256 hex de 64 o `null`,
`occurrences`). Validación estricta, todo-o-nada: un campo
libre (`message`, `path`, …) se rechaza `free_form_field`,
un identificador estable (`android_id`, `device_id`,
`email`, …) `stable_identifier_field`, cualquier otro campo
`unknown_field`, una huella que no sea el hash anonimizado
`invalid_device_fingerprint` — en todos los casos con el
motivo exacto y **sin guardar nada del lote**. Coherente con
la auditoría de privacidad de la Fase 1: 0 campos libres, 0
identificadores estables, el id crudo nunca se acepta ni se
guarda. Paquete no ligado: `404 unknown_package`. Lote
1–128 eventos (el tope de la cola cliente); almacén con tope
configurable y rechazo exacto `alert_store_full`, nunca
descarte silencioso.

### Panel de alertas (datos/API)

`GET /v1/alerts?owner_email=…` (filtro opcional
`package_name`, `limit` 1–500): agregados del dueño
—eventos, ocurrencias, conteo por tipo (los 7 tipos siempre
presentes), huellas anónimas distintas, primera/última
ocurrencia— y la página más reciente de alertas, sin
identificadores estables ni campos libres. Dueño sin
paquetes: `404 unknown_owner`; paquete ajeno:
`404 unknown_package`. La vista previa HTML para el teléfono
del operador se generó en el Grupo 3 desde la evidencia de la
prueba extremo a extremo local; es vista previa, no el panel
real (sin despliegue, sin TLS/auth, almacén en memoria).

### Defecto corregido en el Grupo 3 (A1 seleccionado)

La prueba extremo a extremo local del Grupo 3 encontró un
defecto real: seleccionar el módulo A1 encendía el control
legacy `attestation`, cuya puerta de proveedor en tiempo de
build (`NO_ATTESTATION_PROVIDER`, ningún proveedor se enchufa
en el lane de producción) rechazaba **toda** corrida de
proteger con A1 seleccionado, sin producir APK. Eso
contradecía el contrato de la Fase 2 (A1 sin número de
proyecto Cloud registra no-aplicado con su motivo exacto y el
build se entrega) y hacía imposible ligar un paquete con A1
seleccionado en un trabajo real. Corrección: A1 seleccionado
ata el cableado de instalación Play Integrity
(`attestation_wiring_enabled`) pero no enciende el control
legacy, que sigue solo el toggle explícito del perfil
(`attestation: true` corre la etapa legacy y ata el cableado
sin seleccionar A1; `attestation: false` rechaza el cableado
y A1 registra no-aplicado con ese motivo). El gating STRONG
sigue la regla documentada (Maximum/Hardened exigen STRONG
cuando la atestación corre) solo con número de proyecto
configurado: sin él A1 registra no-aplicado y cerrar el
descifrador sobre evidencia que no puede llegar dejaría el
APK entregado inutilizable en vez de honesto. Test de
regresión: `fase1_a1_and_legacy_attestation_coherence`
actualizado; evidencia extremo a extremo en el reporte de
la Fase 3.

### Límites honestos del Grupo 2

- Registro y alertas **persisten** desde el grupo de
  endurecimiento (§7.3); antes eran solo en memoria.
- La superficie ya tiene TLS/auth (§7.1–7.2): el panel y el
  registro exigen scope operador; atestación, reportes y
  entrega de llave, scope dispositivo.
- Sin cliente real de Google ni proveedor de correo (arriba);
  sin precios horneados; `guard.v1` sigue manifiesto firmado
  en texto plano; Bloqueo 3 (multiproceso con guard por
  proceso, `directBootAware` neutralizado a `"false"` con
  aviso por componente), passthrough API
  24–25, cifrado .so API 26+, STRONG y Maximum estricto
  intactos.

## 7. Endurecimiento para despliegue (preparado, no desplegado)

### 7.1 TLS: dos modos, texto plano nunca fuera de loopback

- **Reverse proxy (recomendado)**: `--behind-reverse-proxy`,
  bind loopback obligatorio, token de operador obligatorio.
  Caddy/nginx terminan TLS (plantillas en `deploy/`); un hop
  que se declara no-HTTPS (`X-Forwarded-Proto: http`) se
  rechaza `403 insecure_proxy_hop`. Ventaja: certificados
  automáticos (Let's Encrypt) sin tocar el binario.
- **TLS nativo**: `--tls-cert/--tls-key` con build
  `--features tls` (rustls, proveedor ring, TLS 1.2+,
  ALPN `http/1.1`, cadena PEM + llave PKCS#8/EC/RSA). Bind
  cualquiera, token de operador obligatorio: TLS cifra el
  cable, no autentica a nadie. Sin la feature, el binario lo
  dice exacto y no sirve. Límite honesto: ring no ofrece
  grupos post-cuánticos; cambiar a aws-lc-rs es un swap de
  proveedor en `http.rs` cuando se quieran.
- **Texto plano**: solo loopback (desarrollo/tests). Un bind
  no-loopback en claro se rechaza con ese motivo exacto.

### 7.2 Autenticación por token con scopes

Bearer token, dos scopes: **operador** (trabajos, paquetes,
panel, registro/rotación/revocación de llaves) y
**dispositivo** (atestación, reportes A2, entrega de llave;
un token filtrado de un APK no puede enviar trabajos ni leer
paneles ajenos). Públicos: solo `GET /v1/health` y
`/v1/catalog`. Respuestas exactas: `401 unauthorized`
(+ `WWW-Authenticate`) sin token válido cuando auth es
requerida, `403 forbidden_scope` con scope débil, y un token
presentado pero inválido se rechaza siempre (nunca degrada
a anónimo en silencio).

Los tokens viven solo en variables de entorno nombradas por
el operador (`--operator-token-env`, `--device-token-env`;
varios separados por coma para rotación con solape). En
memoria quedan solo hashes SHA-256 y la comparación es en
tiempo constante. Token < 32 bytes o variable nombrada pero
ausente = el servidor no arranca, exacto. Configurar un
token implica exigirlo (`--require-auth` lo fuerza también
sin tokens, p. ej. loopback tras proxy propio). Sin tokens
y sin `--require-auth` solo se sirve en loopback de
desarrollo, y el arranque lo imprime en claro.

### 7.3 Rate limits y persistencia

Rate limits (configuración, `429 rate_limited` +
`Retry-After`, token bucket con ráfaga = límite): por IP
600/min general (antes de auth: adivinar tokens también se
frena), 10/min submits de trabajo, 120/min rutas de
dispositivo, y 20/hora entregas de llave por
paquete+dispositivo (dentro del servicio de llaves, por
identidad, así que aguanta tras proxy). Tras reverse proxy
el peer del servidor es el proxy: el límite por cliente lo
pone el proxy (plantillas incluidas) y estos quedan como
techo bruto + límites por identidad. Conexiones concurrentes
con techo (256; exceso `503 server_busy`). El estado de
buckets es en memoria: reiniciar resetea allowances (son
techos anti-abuso, no facturación).

Persistencia por defecto (`--no-persistence` la apaga):
snapshot JSON atómico en `<work-root>/state/state.json`
(0600, temp+fsync+rename+fsync-dir) con registros de
trabajo, registro paquete→correo, alertas y registro de
llaves (maestras solo envueltas bajo la KEK, §7.4). Un
trabajo `ready` sigue descargable tras reiniciar hasta su
TTL; uno en cola/en curso falla `server_restarted` y su
directorio (APK original incluido) se borra y verifica al
arrancar, porque payload y custodia de keystore son solo
memoria y no sobrevivieron. Snapshot corrupto o de otra
versión = no arranca, con el motivo exacto; nunca arranca
vacío perdiendo el registro en silencio. `GET /v1/health`
reporta `auth_required`, `key_delivery_configured` y
`persistence` (`ok`/`error`/`disabled`); un fallo de
snapshot se registra y se ve en health, no se calla. Es un
store de un solo proceso (coherente con la cola de un
worker); multi-proceso necesitaría base de datos real y no
se finge.

### 7.4 Llave entregada por servidor (por app, por dispositivo)

Diseño (`crates/shield-server/src/keys.rs`):

- El APK protegido **no lleva** la llave de la app. El
  operador registra el paquete (debe estar ligado a un
  dueño primero; si no, `404 unknown_package`) y el servidor
  acuña una maestra aleatoria por app, guardada solo
  envuelta (ChaCha20-Poly1305) bajo una KEK del operador
  (`--key-master-env`, base64 32 bytes, `gen-master-key`).
  Sin KEK todo endpoint de llaves responde
  `503 key_delivery_not_configured`: ninguna llave se acuña
  bajo un secreto inventado. Filtración del state file sola
  no da llaves; de la KEK sola, tampoco.
- El dispositivo nunca recibe la maestra: recibe
  `HKDF-SHA256(maestra, paquete|dispositivo|versión)`. Una
  llave extraída de un teléfono rooteado compromete solo
  ese dispositivo; revocarlo o rotar la versión lo corta de
  entregas futuras. El runtime debe consumir llave por
  dispositivo: ese cableado cliente es Fase 4/runtime
  (fuera de este grupo); el contrato servidor y el unwrap de
  referencia (`unwrap_delivered_key`) quedan aquí probados.
- Entrega envuelta a la llave pública X25519 que genera el
  dispositivo: par efímero del servidor por entrega, HKDF
  sobre el secreto compartido con el nonce del cliente como
  salt, ChaCha20-Poly1305 con AAD
  `paquete|dispositivo|versión|expiración|nonce`. Así la
  llave va protegida incluso si TLS termina en el proxy.
  Puntos X25519 de orden pequeño se rechazan. La pública se
  **fija** (pin) en la primera entrega: mismo `device_id`
  con otra pública = `403 device_key_mismatch` hasta que el
  operador revoque/libere el dispositivo.
  `device_id` es hash SHA-256 hex calculado en el
  dispositivo; el id estable crudo nunca llega (misma forma
  de privacidad que A2).
- **Gate de atestación** por política de app
  (`attestation_required`, defecto `true`;
  `require_strong`, defecto `false`). Con gate activo la
  petición lleva `integrity_token` y solo un veredicto A1
  `verified` para ese paquete entrega; manipulación,
  rechazo, caducidad, no-aplicado o no-configurado entregan
  nada, fail-closed, con el motivo A1 exacto
  (`attestation_required` / `attestation_failed` /
  `attestation_not_configured` / `strong_integrity_required`).
  Apps fuera de Play pueden registrarse con el gate apagado
  explícitamente; queda registrado en el record, nunca en
  silencio. Ojo: con gate activo y sin transporte Google
  real enchufado (§6), la entrega responde no-configurado:
  es el comportamiento honesto hasta que exista ese cliente.
- Rotación (`rotate`) acuña versión+1; las viejas siguen
  entregables solo hasta revocarlas (`revoke-version`), la
  gracia es decisión explícita del operador, no un timer
  que deja bricks offline. `expires_at_unix` (defecto 7
  días) es el plazo de re-fetch que el cliente debe honrar:
  una vez desenvuelta, el servidor no puede borrar la llave
  del dispositivo a distancia, y no se finge lo contrario.
  El corte criptográfico es rotación/revocación + runtime
  rechazando versiones viejas.

### 7.5 Bundle de despliegue (preparado, no ejecutado)

`crates/shield-server/deploy/`: unit systemd endurecida
(usuario dedicado, `ProtectSystem=strict`, secretos solo en
`/etc/nexora-shield/server.env` 0600), `Caddyfile.example`,
`nginx.conf.example`, `server.env.example` e `install.sh`
(dry-run por defecto; `--apply` instala pero **no arranca**
nada: deja los pasos impresos). Build:
`cargo build --release -p nexora-shield-server --features tls`.
El host debe tener swap apagado para que la custodia
solo-memoria del keystore (§3) se sostenga, y el entorno de
herramientas del pipeline (JDK/SDK/NDK) si protege de verdad.

## 8. Decisiones que faltan (de Pedro, antes de desplegar)

Nada de esto se despliega sin su sí explícito a cada punto:

1. **Dónde**: ¿qué VPS/host? (¿el de 12 GB, el de 4 GB, otro?)
   Disco/RAM para work-root + artefactos, swap apagado,
   backups del state file y del work-root.
2. **Dominio**: nombre exacto para el servidor (¿subdominio
   de un dominio existente o nuevo?) y DNS.
3. **Modo TLS**: reverse proxy (Caddy recomendado, certs
   automáticos) o TLS nativo con certificados propios.
4. **Secretos**: quién genera y custodia token operador,
   token dispositivo y KEK; dónde se guarda la copia de
   respaldo de la KEK (perderla = llaves maestras
   irrecuperables; rotarla exige re-envolver, no implementado
   como comando todavía).
5. **A1 real**: número de proyecto Cloud del usuario que
   protege + transporte verificador de Google (cliente HTTPS
   y credenciales) — sin eso, el gate de atestación de
   llaves responde no-configurado y A1 sigue no-aplicado.
6. **Política de llaves por app**: ¿atestación requerida
   siempre? ¿STRONG? ¿TTL de re-fetch? ¿gracia al rotar?
7. **Cliente Fase 4/runtime**: cableado que consume la llave
   por dispositivo (genera par X25519 en el dispositivo,
   pide, desenvuelve, honra expiración/versión). Sin eso la
   entrega existe pero ningún APK la usa todavía.
8. **Firma B**: ¿se ofrece certificado del protector en ese
   host? (keystore + contraseñas por entorno).
9. **Límites operativos**: tamaños/rate limits por defecto
   (§7.3) y retención de resultados (24 h) según el host.
