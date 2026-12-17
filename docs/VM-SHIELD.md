# VM Shield

## 1. Propósito

VM Shield es la capa de protección para métodos de máximo valor. Convierte un subconjunto del programa a una representación ejecutada por un runtime propio. No busca virtualizar una aplicación completa.

## 2. Razón

La ofuscación convencional conserva gran parte de la semántica DEX. La virtualización introduce una representación adicional y permite que cada build cambie la codificación interna.

## 3. Selección

Elegibles inicialmente:

- lógica pura;
- validadores;
- pequeñas reglas de negocio;
- funciones criptográficas de glue, no primitivas inventadas;
- checks de licencia;
- operaciones sensibles de tamaño controlado.

Evitar inicialmente:

- métodos UI;
- Compose runtime;
- loops muy calientes;
- reflection compleja;
- native methods;
- synchronized;
- métodos gigantes;
- bytecode raro no soportado.

## 4. Pipeline

    Method DEX IR
        |
        v
    Eligibility
        |
        v
    Semantic normalization
        |
        v
    VM IR
        |
        v
    Per-build allocation
        |
        +--> opcodes
        +--> registers
        +--> constant pool layout
        +--> handler order
        |
        v
    Seal metadata
        |
        v
    Replace original body with bridge
        |
        v
    Runtime interpreter

## 5. Diseño del VM IR

Debe ser:

- tipado suficientemente para validar;
- pequeño;
- independiente del opcode numbering;
- capaz de expresar branches, locals, constants, field access y calls permitidas;
- versionado.

La asignación final de opcodes ocurre después del IR.

## 6. Diversidad

Build A y Build B deben poder asignar distintos números y layouts al mismo IR. La diversidad no debe cambiar semántica.

## 7. Runtime

Requisitos:

- modular;
- sin estado global innecesario;
- validar metadata antes de ejecutar;
- límites de memoria;
- handling controlado de errores;
- telemetría opcional;
- integración con integrity graph.

## 8. Metadata

Metadata VM se cifra/autentica y queda ligada a:

- build id;
- package;
- versión de runtime;
- integrity node.

No contiene la seed maestra.

## 9. Performance

Para cada método candidato se estima:

    cost_score = frequency * instruction_count * vm_penalty

El planner puede rechazar virtualización si excede presupuesto.

## 10. Testing

Differential execution:

- original vs virtualized;
- seeds múltiples;
- values boundary;
- exceptions;
- null;
- arrays;
- object fields;
- calls.

## 11. Seguridad

VM Shield no se vende como "irrompible". Un analista puede estudiar el interpreter. La defensa se basa en:

- selección pequeña;
- mapas per-build;
- metadata protegida;
- integración con integrity;
- runtime diversity futura;
- reducción de reutilización entre builds.

## 12. Versiones futuras

- múltiples dispatch backends;
- superinstructions;
- native interpreter variant;
- mixed interpreters por método;
- profile-guided selection;
- adaptive VM budget.

Cada nueva variante debe pasar el mismo verifier y suite diferencial.

## 13. V1 ampliada (implementada en `shield-vm`)

Superficie ejecutable hoy en la capa VM (`EligibilityPolicy::v1_expanded`):

- Valores de primera clase: `boolean`, `long` y `String`
  (`VmValue::Bool`/`Long`/`Text`), además de `int`, referencias y null.
- `long`: aritmética, shifts, `cmp-long`, `const-wide*`, moves/fields/
  results wide, parámetros y argumentos wide comprimidos a un registro.
- `boolean`: lógica and/or/xor/not, branch-on-zero, retorno `Z`
  convertido a `Bool`, `aget/aput-boolean` e `iget/sget-boolean` vía host.
- `String`: `const-string` carga el valor `Text`; igualdad por contenido.
- Arrays: `new-array`, `filled-new-array`, `array-length`, `aget-*`/
  `aput-*` (int/long/boolean/byte/char/short/objeto) vía contrato
  `VmHost`, con excepciones Java (`NullPointerException`,
  `ArrayIndexOutOfBoundsException`, `NegativeArraySizeException`)
  despachadas a handlers.
- Objetos: `new-instance`, `check-cast`, `instance-of` vía `VmHost`;
  campos de instancia/estáticos y llamadas por el mismo contrato.
  `MemoryHost` es el host de referencia en memoria (heap, campos,
  handlers de llamada registrados, supertipos declarados).
- Handlers tipados y catch-all para todas las operaciones nuevas.
- Bytecode cifrado: `EncryptedVmProgram` sella programa completo
  (stream de opcodes + constantes incl. Strings + handlers) con
  XChaCha20-Poly1305; la clave la aporta el llamador desde el
  `KeySchedule`/raíz entregada por servidor, nunca literal en el
  artefacto. Apertura fail-closed ante clave/nonce/AAD incorrectos.

Límites honestos:

- `float`/`double` siguen fuera (firma `F`/`D` rechazada);
  `invoke-dynamic`/polymorphic, payloads switch/fill-array-data y
  monitores tampoco entran.
- El tier nativo Android (`shield-native`, stub `run(I[I)I`) sigue
  ejecutando solo métodos puros `int` sin host: la V1 ampliada aún
  no está cableada al stub/JNI del APK ni a la selección del
  protector; falta el host JNI (handles `Ref` <-> `jobject`,
  llamadas/campos por JNI) y stubs por firma.
- La identidad de `String` es por contenido; objetos/arrays usan
  handles del host, cuya identidad/GC es contrato del host.
