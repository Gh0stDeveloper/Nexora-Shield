.class public Ldev/nexora/shield/profile/Store;
.super Ljava/lang/Object;
.source "Store.java"

# Static counter (round 8, profile fixture): renamable filler.
# The field is deliberately named tallyValue, not tally: a field
# and a method sharing one name string would force the rename
# planner to rename (or skip) both together, which is a different
# test.


.field private static tallyValue:I


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static tally()I
    .registers 1

    sget v0, Ldev/nexora/shield/profile/Store;->tallyValue:I

    return v0
.end method


.method public static bumpTally()I
    .registers 2

    sget v0, Ldev/nexora/shield/profile/Store;->tallyValue:I
    add-int/lit8 v0, v0, 0x1
    sput v0, Ldev/nexora/shield/profile/Store;->tallyValue:I

    return v0
.end method


.method public static fromChars([C)Ljava/lang/String;
    .registers 2

    # Builds a String from a char array (round 8, profile fixture):
    # this reference is the string layer's decode prerequisite
    # (`String.<init>([C)V` + the `[C` type). Without any code in
    # the DEX referencing it, the flow/string layers stay off with
    # "DEX does not reference [C / String.<init>([C)V; no inline
    # decoder is available" — recorded as a dex-transform
    # degradation in the profile evidence. A real app that builds
    # strings from char arrays carries the reference; the fixture
    # must too, so the profile e2e verifies the FULL profile with
    # zero degradations.
    new-instance v0, Ljava/lang/String;
    invoke-direct {v0, p0}, Ljava/lang/String;-><init>([C)V

    return-object v0
.end method


.method public static setTally(I)V
    .registers 1

    sput p0, Ldev/nexora/shield/profile/Store;->tallyValue:I

    return-void
.end method
