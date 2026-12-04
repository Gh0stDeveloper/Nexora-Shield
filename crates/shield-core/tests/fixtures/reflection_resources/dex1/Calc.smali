.class public Ldev/nexora/shield/reflect/Calc;
.super Ljava/lang/Object;
.source "Calc.java"

# Pure-int static helpers (round 7, R3): renamable filler that
# proves the rename still runs on the non-reflected symbols while
# the reflected ones stay. Names are deliberately distinctive:
# none of them may appear as a substring in any res/ or asset text
# entry, or the O.1.3 text gate fails the transform (round-6
# finding R6.3 #14).


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static addNums(II)I
    .registers 2

    add-int v0, p0, p1

    return v0
.end method


.method public static subNums(II)I
    .registers 2

    sub-int v0, p0, p1

    return v0
.end method


.method public static mulNums(II)I
    .registers 2

    mul-int v0, p0, p1

    return v0
.end method


.method public static clampNums(III)I
    .registers 4

    if-lt p0, p1, :cond_low
    if-gt p0, p2, :cond_high
    return p0
    :cond_low
    return p1
    :cond_high
    return p2
.end method
