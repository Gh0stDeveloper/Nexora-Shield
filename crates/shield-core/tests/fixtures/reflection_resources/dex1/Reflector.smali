.class public Ldev/nexora/shield/reflect/Reflector;
.super Ljava/lang/Object;
.source "Reflector.java"

# The reflection call sites (round 7, R3): the two paths that must
# keep resolving after the rename.
#
# Path 1 (literal): Class.forName with the full dotted class name
# as one const-string literal, getMethod with the literal method
# name. The round-6 CompatibilityAnalyzer already protects exactly
# this shape: a runtime literal equal to a class's dotted name
# protects the class descriptor, and a runtime literal equal to a
# method name protects that method name (protected_string_indices,
# which the rename planner already skips).
#
# Path 2 (concatenation, traceable): the same class name built at
# runtime from two const-string fragments via StringBuilder, then
# Class.forName + getMethod with the literal method name. The
# round-6 analyzer does NOT resolve this: neither fragment equals
# the dotted name, so only the R3 string-flow analysis can prove
# that both fragments name ReflectTarget. If R3 does not resolve
# it, ReflectTarget (or compute) gets renamed and this path breaks
# at runtime — that is the discriminating case of this fixture.
#
# Lengths are deliberate, not accidental: the string encoder only
# encodes literals of length 4..=32 (strings.rs
# MIN/MAX_OBFUSCATED_STRING_LEN). The full dotted name is 39 chars,
# the concatenation prefix is 37 chars and the suffix is 2 chars,
# so all three reflection strings sit OUTSIDE the encoder's range
# and survive intact in the unpacked DEX by the encoder's own rule
# (the R3 allowlist's "no-eliminación de strings" is then a
# regression check, not a hope). The method-name literals "greet"
# (5) and "compute" (7) are inside the range but survive because
# they are also method names (is_literal_only_string is false for
# them). NO unresolvable reflection lives here: the non-resolvable
# case belongs in analyst A's unit test, not in this fixture.


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static resolveByName()Ljava/lang/String;
    .registers 4

    const-string v0, "dev.nexora.shield.reflect.ReflectTarget"
    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    const-string v1, "greet"
    const/4 v2, 0x0
    new-array v2, v2, [Ljava/lang/Class;
    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v1
    const/4 v2, 0x0
    const/4 v3, 0x0
    invoke-virtual {v1, v2, v3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v2
    check-cast v2, Ljava/lang/String;

    return-object v2
.end method


.method public static resolveByConcat()Ljava/lang/String;
    .registers 6

    const-string v0, "dev.nexora.shield.reflect.ReflectTarg"
    const-string v1, "et"
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    const-string v1, "compute"
    const/4 v2, 0x1
    new-array v2, v2, [Ljava/lang/Class;
    sget-object v3, Ljava/lang/Integer;->TYPE:Ljava/lang/Class;
    const/4 v4, 0x0
    aput-object v3, v2, v4
    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v1
    const/4 v2, 0x0
    const/4 v3, 0x1
    new-array v3, v3, [Ljava/lang/Object;
    const/4 v4, 0x7
    invoke-static {v4}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
    move-result-object v4
    const/4 v5, 0x0
    aput-object v4, v3, v5
    invoke-virtual {v1, v2, v3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/Object;->toString()Ljava/lang/String;
    move-result-object v2

    return-object v2
.end method
