//! V1 expanded VM tests: boolean/long/String values, arrays, objects,
//! calls, fields, handlers, DEX lowering of the new surface, and
//! AEAD-encrypted bytecode. Execution uses the in-crate `MemoryHost`
//! reference heap; the Android JNI host is a separate lane.

use nexora_shield_dex::{
    ClassData, ClassDef, CodeItem, DexFile, DexHeader, DexString, EncodedMethod, FieldId,
    Instruction, MethodId, ProtoId, ReferenceKind, TypeId, ACC_STATIC, DEX_ENDIAN_CONSTANT,
    DEX_HEADER_SIZE, NO_INDEX,
};
use nexora_shield_vm::{
    ArrayKind, BinaryConstOp, BranchCondition, ConstantPool, ConvertOp, DexLowerer,
    EligibilityAnalyzer, EligibilityFeature, EligibilityPolicy, EncryptedVmProgram,
    ExecutionConfig, Interpreter, LongOp, MemoryHost, NullHost, OpcodeAllocation, OpcodeStream,
    ShiftOp, VmConstant, VmError, VmExceptionHandler, VmInstruction, VmMethod, VmRegister, VmValue,
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn reg(index: u16) -> VmRegister {
    VmRegister(index)
}

fn method(
    register_count: u16,
    parameters: Vec<u16>,
    instructions: Vec<VmInstruction>,
    constants: ConstantPool,
    handlers: Vec<VmExceptionHandler>,
) -> VmMethod {
    VmMethod {
        method_idx: 500,
        register_count,
        parameter_registers: parameters.into_iter().map(reg).collect(),
        instructions,
        constants,
        handlers,
    }
}

#[test]
fn long_arithmetic_shifts_compare_and_div_zero_handler() -> Result<(), Box<dyn std::error::Error>> {
    // (a + b) << 2, compared against a; division by zero is caught.
    let program = method(
        5,
        vec![0, 1],
        vec![
            VmInstruction::LongBinary {
                operation: LongOp::Add,
                dst: reg(2),
                left: reg(0),
                right: reg(1),
            },
            VmInstruction::Convert {
                operation: ConvertOp::IntToLong,
                dst: reg(3),
                src: reg(4),
            },
            VmInstruction::LongBinary {
                operation: LongOp::Shl,
                dst: reg(2),
                left: reg(2),
                right: reg(4),
            },
            VmInstruction::CompareLong {
                dst: reg(3),
                left: reg(2),
                right: reg(0),
            },
            VmInstruction::Return { src: reg(2) },
        ],
        ConstantPool::default(),
        Vec::new(),
    );
    let mut host = MemoryHost::new();
    // v4 is uninitialized in this shape; use a const instead below.
    let mut constants = ConstantPool::default();
    let two = constants.intern(VmConstant::Int(2))?;
    let mut program = program;
    program.constants = constants;
    program.instructions[1] = VmInstruction::LoadConst {
        dst: reg(4),
        constant: two,
    };
    let result = Interpreter::execute(
        &program,
        &[VmValue::Long(40), VmValue::Long(2)],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert_eq!(result.value, VmValue::Long(168));

    // Long division by zero dispatches to the typed handler and the
    // exception register receives a materialized reference.
    let div = method(
        4,
        vec![0, 1],
        vec![
            VmInstruction::LongBinary {
                operation: LongOp::Div,
                dst: reg(2),
                left: reg(0),
                right: reg(1),
            },
            VmInstruction::Return { src: reg(2) },
            VmInstruction::Convert {
                operation: ConvertOp::IntToLong,
                dst: reg(2),
                src: reg(3),
            },
            VmInstruction::Return { src: reg(2) },
        ],
        {
            let mut pool = ConstantPool::default();
            pool.intern(VmConstant::Int(-7))?;
            pool
        },
        vec![VmExceptionHandler {
            start: 0,
            end: 1,
            target: 2,
            type_name: Some("Ljava/lang/ArithmeticException;".to_owned()),
            exception_register: Some(reg(3)),
        }],
    );
    // v3 holds the exception ref in the handler; convert would fail,
    // so instead return it directly to prove materialization.
    let mut div = div;
    div.instructions[2] = VmInstruction::Move {
        dst: reg(2),
        src: reg(3),
    };
    let result = Interpreter::execute(
        &div,
        &[VmValue::Long(10), VmValue::Long(0)],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert!(matches!(result.value, VmValue::Ref(_)));
    assert_eq!(
        host.object_type(&result.value).as_deref(),
        Some("Ljava/lang/ArithmeticException;")
    );
    Ok(())
}

#[test]
fn boolean_logic_branch_and_string_values() -> Result<(), Box<dyn std::error::Error>> {
    let mut constants = ConstantPool::default();
    let greeting = constants.intern(VmConstant::String("hola-nexora".to_owned()))?;
    let program = method(
        4,
        vec![0, 1],
        vec![
            VmInstruction::And {
                dst: reg(2),
                left: reg(0),
                right: reg(1),
            },
            VmInstruction::Branch {
                condition: BranchCondition::EqZero,
                left: reg(2),
                right: None,
                target: 4,
            },
            VmInstruction::LoadConst {
                dst: reg(3),
                constant: greeting,
            },
            VmInstruction::Return { src: reg(3) },
            VmInstruction::Not {
                dst: reg(2),
                src: reg(2),
            },
            VmInstruction::Return { src: reg(2) },
        ],
        constants,
        Vec::new(),
    );
    let mut host = MemoryHost::new();
    let yes = Interpreter::execute(
        &program,
        &[VmValue::Bool(true), VmValue::Bool(true)],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert_eq!(yes.value, VmValue::Text("hola-nexora".to_owned()));
    let no = Interpreter::execute(
        &program,
        &[VmValue::Bool(true), VmValue::Bool(false)],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert_eq!(no.value, VmValue::Bool(true));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn arrays_objects_fields_calls_and_handlers() -> Result<(), Box<dyn std::error::Error>> {
    let mut constants = ConstantPool::default();
    let int_array = constants.intern(VmConstant::Type("[I".to_owned()))?;
    let widget = constants.intern(VmConstant::Type("LWidget;".to_owned()))?;
    let object = constants.intern(VmConstant::Type("Ljava/lang/Object;".to_owned()))?;
    let three = constants.intern(VmConstant::Int(3))?;
    let zero = constants.intern(VmConstant::Int(0))?;
    let forty_two = constants.intern(VmConstant::Int(42))?;

    // arr = new int[3]; arr[0] = 42; w = new Widget; w.field7 = arr;
    // len = arr.length; ok = w instanceof Object; checkcast w;
    // return call(9, w, len)  -- handler returns len + arr[0] via arg.
    let program = method(
        8,
        vec![],
        vec![
            VmInstruction::LoadConst {
                dst: reg(0),
                constant: three,
            },
            VmInstruction::NewArray {
                dst: reg(1),
                size: reg(0),
                type_const: int_array,
            },
            VmInstruction::LoadConst {
                dst: reg(0),
                constant: zero,
            },
            VmInstruction::LoadConst {
                dst: reg(2),
                constant: forty_two,
            },
            VmInstruction::ArrayStore {
                array: reg(1),
                index: reg(0),
                src: reg(2),
                kind: ArrayKind::Int,
            },
            VmInstruction::NewInstance {
                dst: reg(3),
                type_const: widget,
            },
            VmInstruction::StoreField {
                object: Some(reg(3)),
                field: 7,
                src: reg(1),
            },
            VmInstruction::LoadField {
                dst: reg(4),
                object: Some(reg(3)),
                field: 7,
            },
            VmInstruction::ArrayLength {
                dst: reg(5),
                array: reg(4),
            },
            VmInstruction::InstanceOf {
                dst: reg(6),
                src: reg(3),
                type_const: object,
            },
            VmInstruction::CheckCast {
                src: reg(3),
                type_const: widget,
            },
            VmInstruction::Branch {
                condition: BranchCondition::EqZero,
                left: reg(6),
                right: None,
                target: 14,
            },
            VmInstruction::Call {
                dst: Some(reg(7)),
                method: 9,
                args: vec![reg(3), reg(5)],
            },
            VmInstruction::Return { src: reg(7) },
            VmInstruction::LoadConst {
                dst: reg(7),
                constant: zero,
            },
            VmInstruction::Return { src: reg(7) },
        ],
        constants,
        Vec::new(),
    );
    let mut host = MemoryHost::new();
    host.register_call(9, |args| {
        // (Widget ref, length) -> length * 100
        let length = args
            .get(1)
            .and_then(|value| value.as_int().ok())
            .unwrap_or(0);
        Ok(VmValue::Int(length * 100))
    });
    let result = Interpreter::execute(&program, &[], &mut host, ExecutionConfig::default())?;
    assert_eq!(result.value, VmValue::Int(300));

    // Out-of-bounds and negative size dispatch to handlers.
    let mut constants = ConstantPool::default();
    let int_array = constants.intern(VmConstant::Type("[I".to_owned()))?;
    let one = constants.intern(VmConstant::Int(1))?;
    let five = constants.intern(VmConstant::Int(5))?;
    let minus = constants.intern(VmConstant::Int(-1))?;
    let oob = method(
        4,
        vec![],
        vec![
            VmInstruction::LoadConst {
                dst: reg(0),
                constant: one,
            },
            VmInstruction::NewArray {
                dst: reg(1),
                size: reg(0),
                type_const: int_array,
            },
            VmInstruction::LoadConst {
                dst: reg(0),
                constant: five,
            },
            VmInstruction::ArrayLoad {
                dst: reg(2),
                array: reg(1),
                index: reg(0),
                kind: ArrayKind::Int,
            },
            VmInstruction::Return { src: reg(2) },
            VmInstruction::LoadConst {
                dst: reg(2),
                constant: minus,
            },
            VmInstruction::Return { src: reg(2) },
        ],
        constants,
        vec![VmExceptionHandler {
            start: 0,
            end: 4,
            target: 5,
            type_name: Some("Ljava/lang/ArrayIndexOutOfBoundsException;".to_owned()),
            exception_register: None,
        }],
    );
    let result = Interpreter::execute(&oob, &[], &mut host, ExecutionConfig::default())?;
    assert_eq!(result.value, VmValue::Int(-1));

    // NullHost still fails closed on every host operation.
    let mut null_host = NullHost;
    assert!(
        Interpreter::execute(&program, &[], &mut null_host, ExecutionConfig::default()).is_err()
    );
    Ok(())
}

#[test]
fn filled_array_and_boolean_array_coercion() -> Result<(), Box<dyn std::error::Error>> {
    let mut constants = ConstantPool::default();
    let long_array = constants.intern(VmConstant::Type("[J".to_owned()))?;
    let bool_array = constants.intern(VmConstant::Type("[Z".to_owned()))?;
    let a = constants.intern(VmConstant::Long(1_000_000_000_000))?;
    let b = constants.intern(VmConstant::Long(2))?;
    let one = constants.intern(VmConstant::Int(1))?;
    let zero = constants.intern(VmConstant::Int(0))?;
    let program = method(
        7,
        vec![],
        vec![
            VmInstruction::LoadConst {
                dst: reg(0),
                constant: a,
            },
            VmInstruction::LoadConst {
                dst: reg(1),
                constant: b,
            },
            VmInstruction::FilledNewArray {
                dst: reg(2),
                type_const: long_array,
                args: vec![reg(0), reg(1)],
            },
            VmInstruction::LoadConst {
                dst: reg(3),
                constant: one,
            },
            VmInstruction::ArrayLoad {
                dst: reg(4),
                array: reg(2),
                index: reg(3),
                kind: ArrayKind::Long,
            },
            VmInstruction::LoadConst {
                dst: reg(5),
                constant: one,
            },
            VmInstruction::FilledNewArray {
                dst: reg(6),
                type_const: bool_array,
                args: vec![reg(5)],
            },
            VmInstruction::LoadConst {
                dst: reg(3),
                constant: zero,
            },
            VmInstruction::ArrayLoad {
                dst: reg(5),
                array: reg(6),
                index: reg(3),
                kind: ArrayKind::Bool,
            },
            VmInstruction::Branch {
                condition: BranchCondition::EqZero,
                left: reg(5),
                right: None,
                target: 11,
            },
            VmInstruction::Return { src: reg(4) },
            VmInstruction::LoadConst {
                dst: reg(4),
                constant: zero,
            },
            VmInstruction::Return { src: reg(4) },
        ],
        constants,
        Vec::new(),
    );
    let mut host = MemoryHost::new();
    let result = Interpreter::execute(&program, &[], &mut host, ExecutionConfig::default())?;
    assert_eq!(result.value, VmValue::Long(2));
    Ok(())
}

#[test]
fn opcode_stream_round_trips_expanded_instructions() -> Result<(), Box<dyn std::error::Error>> {
    let instructions = vec![
        VmInstruction::BinaryConst {
            operation: BinaryConstOp::Rsub,
            dst: reg(0),
            src: reg(1),
            constant: -12345,
        },
        VmInstruction::LongBinary {
            operation: LongOp::Ushr,
            dst: reg(0),
            left: reg(1),
            right: reg(2),
        },
        VmInstruction::IntShift {
            operation: ShiftOp::Shr,
            dst: reg(0),
            left: reg(1),
            right: reg(2),
        },
        VmInstruction::Convert {
            operation: ConvertOp::IntToBool,
            dst: reg(0),
            src: reg(1),
        },
        VmInstruction::NewInstance {
            dst: reg(0),
            type_const: 3,
        },
        VmInstruction::CheckCast {
            src: reg(0),
            type_const: 3,
        },
        VmInstruction::InstanceOf {
            dst: reg(1),
            src: reg(0),
            type_const: 4,
        },
        VmInstruction::NewArray {
            dst: reg(1),
            size: reg(2),
            type_const: 5,
        },
        VmInstruction::FilledNewArray {
            dst: reg(1),
            type_const: 5,
            args: vec![reg(0), reg(2)],
        },
        VmInstruction::ArrayLength {
            dst: reg(3),
            array: reg(1),
        },
        VmInstruction::ArrayLoad {
            dst: reg(3),
            array: reg(1),
            index: reg(2),
            kind: ArrayKind::Bool,
        },
        VmInstruction::ArrayStore {
            array: reg(1),
            index: reg(2),
            src: reg(3),
            kind: ArrayKind::Object,
        },
        VmInstruction::ReturnVoid,
    ];
    let allocation = OpcodeAllocation::derive_public("v1-expanded-roundtrip")?;
    let stream = OpcodeStream::encode(&instructions, &allocation)?;
    assert_eq!(stream.decode(&allocation)?, instructions);
    Ok(())
}

#[test]
fn encrypted_program_hides_bytecode_and_string_constants() -> Result<(), Box<dyn std::error::Error>>
{
    let mut constants = ConstantPool::default();
    let secret = constants.intern(VmConstant::String("clave-secreta-nexora".to_owned()))?;
    let program = method(
        1,
        vec![],
        vec![
            VmInstruction::LoadConst {
                dst: reg(0),
                constant: secret,
            },
            VmInstruction::Return { src: reg(0) },
        ],
        constants,
        Vec::new(),
    );
    let allocation = OpcodeAllocation::derive_public("v1-expanded-encrypted")?;
    let key = Zeroizing::new([0x42_u8; 32]);
    let sealed = EncryptedVmProgram::seal(&program, &allocation, &key, [0x07_u8; 24])?;

    // Neither the string constant nor the method shape is readable.
    let needle = b"clave-secreta-nexora";
    assert!(!sealed
        .ciphertext
        .windows(needle.len())
        .any(|window| window == needle));

    let mut host = MemoryHost::new();
    let result = sealed.execute(
        &allocation,
        &key,
        &[],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert_eq!(
        result.value,
        VmValue::Text("clave-secreta-nexora".to_owned())
    );

    // Wrong key, tampered ciphertext and wrong allocation all fail
    // closed before anything executes.
    let wrong_key = Zeroizing::new([0x43_u8; 32]);
    assert_eq!(
        sealed.open(&allocation, &wrong_key),
        Err(VmError::BytecodeAuthenticationFailed)
    );
    let mut tampered = sealed.clone();
    tampered.ciphertext[0] ^= 1;
    assert_eq!(
        tampered.open(&allocation, &key),
        Err(VmError::BytecodeAuthenticationFailed)
    );
    let other = OpcodeAllocation::derive_public("v1-expanded-other-build")?;
    assert_eq!(
        sealed.open(&other, &key),
        Err(VmError::BytecodeAuthenticationFailed)
    );
    Ok(())
}

// ---- DEX lowering fixtures ----

struct Fixture {
    strings: Vec<String>,
    types: Vec<u16>,
    return_type: u32,
    parameters: Vec<u16>,
    fields: Vec<FieldId>,
    methods: Vec<MethodId>,
    registers: u16,
    ins: u16,
    insns: Vec<u16>,
    instructions: Vec<Instruction>,
}

fn insn(offset: u32, opcode: u8, width: u32) -> Instruction {
    Instruction {
        offset,
        opcode,
        width,
        pseudo: None,
        branch_targets: Vec::new(),
        reference: None,
        secondary_reference: None,
    }
}

fn insn_ref(offset: u32, opcode: u8, width: u32, kind: ReferenceKind, index: u32) -> Instruction {
    Instruction {
        reference: Some((kind, index)),
        ..insn(offset, opcode, width)
    }
}

fn build_dex(fixture: Fixture) -> DexFile {
    let insns_size = u32::try_from(fixture.insns.len()).unwrap_or(u32::MAX);
    let code = CodeItem {
        offset: 1,
        registers_size: fixture.registers,
        ins_size: fixture.ins,
        outs_size: 2,
        tries_size: 0,
        debug_info_off: 0,
        insns_size,
        insns: fixture.insns,
        instructions: fixture.instructions,
        tries: Vec::new(),
        handlers: Vec::new(),
    };
    DexFile {
        bytes: Vec::new(),
        header: DexHeader {
            version: "035".to_owned(),
            checksum: 0,
            signature: [0; 20],
            file_size: DEX_HEADER_SIZE,
            header_size: DEX_HEADER_SIZE,
            endian_tag: DEX_ENDIAN_CONSTANT,
            link_size: 0,
            link_off: 0,
            map_off: 0,
            string_ids_size: u32::try_from(fixture.strings.len()).unwrap_or(0),
            string_ids_off: 0,
            type_ids_size: u32::try_from(fixture.types.len()).unwrap_or(0),
            type_ids_off: 0,
            proto_ids_size: 1,
            proto_ids_off: 0,
            field_ids_size: u32::try_from(fixture.fields.len()).unwrap_or(0),
            field_ids_off: 0,
            method_ids_size: u32::try_from(fixture.methods.len()).unwrap_or(0),
            method_ids_off: 0,
            class_defs_size: 1,
            class_defs_off: 0,
            data_size: 0,
            data_off: 0,
        },
        strings: fixture
            .strings
            .iter()
            .map(|value| DexString {
                value: value.clone(),
                data_offset: 0,
                data_start: 0,
                byte_len: u32::try_from(value.len()).unwrap_or(0),
                utf16_len: u32::try_from(value.len()).unwrap_or(0),
            })
            .collect(),
        types: fixture
            .types
            .iter()
            .map(|descriptor_idx| TypeId {
                descriptor_idx: u32::from(*descriptor_idx),
            })
            .collect(),
        protos: vec![ProtoId {
            shorty_idx: 0,
            return_type_idx: fixture.return_type,
            parameters_off: 0,
            parameters: fixture.parameters,
        }],
        fields: fixture.fields,
        methods: fixture.methods,
        classes: vec![ClassDef {
            class_idx: 1,
            access_flags: 0,
            superclass_idx: NO_INDEX,
            interfaces_off: 0,
            source_file_idx: NO_INDEX,
            annotations_off: 0,
            class_data_off: 1,
            static_values_off: 0,
        }],
        class_data: BTreeMap::from([(
            1,
            ClassData {
                static_fields: Vec::new(),
                instance_fields: Vec::new(),
                direct_methods: vec![EncodedMethod {
                    method_idx: 0,
                    access_flags: ACC_STATIC,
                    code_off: 1,
                }],
                virtual_methods: Vec::new(),
            },
        )]),
        code_items: BTreeMap::from([(1, code)]),
    }
}

#[test]
fn lowering_long_add_with_wide_parameters() -> Result<(), Box<dyn std::error::Error>> {
    // static long addLong(long, long): add-long v0, v2, v4; return-wide v0
    let dex = build_dex(Fixture {
        strings: vec!["J".into(), "LTest;".into(), "addLong".into()],
        types: vec![0, 1],
        return_type: 0,
        parameters: vec![0, 0],
        fields: Vec::new(),
        methods: vec![MethodId {
            class_idx: 1,
            proto_idx: 0,
            name_idx: 2,
        }],
        registers: 6,
        ins: 4,
        insns: vec![0x009b, 0x0402, 0x0010],
        instructions: vec![insn(0, 0x9b, 2), insn(2, 0x10, 1)],
    });
    let report = EligibilityAnalyzer::analyze(&dex, 0, EligibilityPolicy::v1_expanded());
    assert!(report.eligible, "reasons: {:?}", report.reasons);
    assert!(report.features.contains(&EligibilityFeature::LongValues));
    let lowered = DexLowerer::lower(&dex, 0, EligibilityPolicy::v1_expanded())?;
    // Wide pairs compressed: params are v2 and v4, not v2..v5.
    assert_eq!(lowered.parameter_registers, vec![reg(2), reg(4)]);
    let mut host = MemoryHost::new();
    let result = Interpreter::execute(
        &lowered,
        &[VmValue::Long(1_000_000_000_000), VmValue::Long(23)],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert_eq!(result.value, VmValue::Long(1_000_000_000_023));
    Ok(())
}

#[test]
fn lowering_boolean_return_converts_to_bool() -> Result<(), Box<dyn std::error::Error>> {
    // static boolean isZero(int): if-eqz p0, true; const/4 v0,0;
    // return v0; true: const/4 v0,1; return v0
    let mut branch = insn(0, 0x38, 2);
    branch.branch_targets = vec![4];
    let dex = build_dex(Fixture {
        strings: vec!["I".into(), "LTest;".into(), "isZero".into(), "Z".into()],
        types: vec![0, 1, 3],
        return_type: 2,
        parameters: vec![0],
        fields: Vec::new(),
        methods: vec![MethodId {
            class_idx: 1,
            proto_idx: 0,
            name_idx: 2,
        }],
        registers: 3,
        ins: 1,
        insns: vec![0x0238, 0x0004, 0x0012, 0x000f, 0x1012, 0x000f],
        instructions: vec![
            branch,
            insn(2, 0x12, 1),
            insn(3, 0x0f, 1),
            insn(4, 0x12, 1),
            insn(5, 0x0f, 1),
        ],
    });
    let lowered = DexLowerer::lower(&dex, 0, EligibilityPolicy::v1_expanded())?;
    let mut host = MemoryHost::new();
    for (input, expected) in [(0, true), (5, false)] {
        let result = Interpreter::execute(
            &lowered,
            &[VmValue::Int(input)],
            &mut host,
            ExecutionConfig::default(),
        )?;
        assert_eq!(result.value, VmValue::Bool(expected));
    }
    Ok(())
}

#[test]
fn lowering_string_filled_array_and_wide_call() -> Result<(), Box<dyn std::error::Error>> {
    // static String greeting(): const-string v0, "hola"; return-object v0
    let dex = build_dex(Fixture {
        strings: vec![
            "Ljava/lang/String;".into(),
            "LTest;".into(),
            "greeting".into(),
            "hola".into(),
        ],
        types: vec![0, 1],
        return_type: 0,
        parameters: Vec::new(),
        fields: Vec::new(),
        methods: vec![MethodId {
            class_idx: 1,
            proto_idx: 0,
            name_idx: 2,
        }],
        registers: 1,
        ins: 0,
        insns: vec![0x001a, 0x0003, 0x0011],
        instructions: vec![
            insn_ref(0, 0x1a, 2, ReferenceKind::String, 3),
            insn(2, 0x11, 1),
        ],
    });
    let report = EligibilityAnalyzer::analyze(&dex, 0, EligibilityPolicy::v1_expanded());
    assert!(report.features.contains(&EligibilityFeature::Strings));
    let lowered = DexLowerer::lower(&dex, 0, EligibilityPolicy::v1_expanded())?;
    let mut host = MemoryHost::new();
    let result = Interpreter::execute(&lowered, &[], &mut host, ExecutionConfig::default())?;
    assert_eq!(result.value, VmValue::Text("hola".to_owned()));

    // static long viaCall(long): invoke-static {v2, v3}, helper;
    // move-result-wide v0; return-wide v0. The host must receive ONE
    // Long argument, not the wide register pair.
    let dex = build_dex(Fixture {
        strings: vec![
            "J".into(),
            "LTest;".into(),
            "viaCall".into(),
            "helper".into(),
        ],
        types: vec![0, 1],
        return_type: 0,
        parameters: vec![0],
        fields: Vec::new(),
        methods: vec![
            MethodId {
                class_idx: 1,
                proto_idx: 0,
                name_idx: 2,
            },
            MethodId {
                class_idx: 1,
                proto_idx: 0,
                name_idx: 3,
            },
        ],
        registers: 4,
        ins: 2,
        insns: vec![0x2071, 0x0001, 0x0032, 0x000b, 0x0010],
        instructions: vec![
            insn_ref(0, 0x71, 3, ReferenceKind::Method, 1),
            insn(3, 0x0b, 1),
            insn(4, 0x10, 1),
        ],
    });
    let lowered = DexLowerer::lower(&dex, 0, EligibilityPolicy::v1_expanded())?;
    let mut host = MemoryHost::new();
    host.register_call(1, |args| {
        assert_eq!(args.len(), 1);
        Ok(VmValue::Long(args[0].as_long().unwrap_or(0) + 1))
    });
    let result = Interpreter::execute(
        &lowered,
        &[VmValue::Long(41)],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert_eq!(result.value, VmValue::Long(42));
    Ok(())
}

#[test]
fn eligibility_refuses_float_signature() {
    let dex = build_dex(Fixture {
        strings: vec!["F".into(), "LTest;".into(), "f".into()],
        types: vec![0, 1],
        return_type: 0,
        parameters: vec![0],
        fields: Vec::new(),
        methods: vec![MethodId {
            class_idx: 1,
            proto_idx: 0,
            name_idx: 2,
        }],
        registers: 2,
        ins: 1,
        insns: vec![0x010f],
        instructions: vec![insn(0, 0x0f, 1)],
    });
    let report = EligibilityAnalyzer::analyze(&dex, 0, EligibilityPolicy::v1_expanded());
    assert!(!report.eligible);
    assert!(report
        .reasons
        .contains(&nexora_shield_vm::EligibilityReason::FloatValueUnsupported));
}
