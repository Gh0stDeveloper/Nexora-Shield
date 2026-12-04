.class public final Ldev/nexora/shield/fixture/Calc;
.super Ljava/lang/Object;
.source "Calc.java"


.method private constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static add(II)I
    .registers 2

    add-int v0, p0, p1

    return v0
.end method


.method public static mul(II)I
    .registers 2

    mul-int v0, p0, p1

    return v0
.end method


.method public static score(III)I
    .registers 3

    mul-int v0, p0, p1
    add-int v0, v0, p2

    return v0
.end method


.method public static clamp(III)I
    .registers 3

    if-lt p0, p1, :lo_ok
    move p0, p1

    :lo_ok
    if-le p0, p2, :hi_ok
    move p0, p2

    :hi_ok
    return p0
.end method
