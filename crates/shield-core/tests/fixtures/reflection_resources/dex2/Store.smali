.class public Ldev/nexora/shield/reflect/Store;
.super Ljava/lang/Object;
.source "Store.java"

# Static counter (round 7, R3): renamable filler in DEX2, called
# across DEXes from ReflectService.onCreate (DEX1). The field is
# deliberately named tallyValue, not tally: a field and a method
# sharing one name string would force the rename planner to rename
# (or skip) both together, which is a different test.


.field private static tallyValue:I


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static tally()I
    .registers 1

    sget v0, Ldev/nexora/shield/reflect/Store;->tallyValue:I

    return v0
.end method


.method public static bumpTally()I
    .registers 2

    sget v0, Ldev/nexora/shield/reflect/Store;->tallyValue:I
    add-int/lit8 v0, v0, 0x1
    sput v0, Ldev/nexora/shield/reflect/Store;->tallyValue:I

    return v0
.end method


.method public static setTally(I)V
    .registers 1

    sput p0, Ldev/nexora/shield/reflect/Store;->tallyValue:I

    return-void
.end method
