.class public final Ldev/nexora/shield/universal/Maths;
.super Ljava/lang/Object;
.source "Maths.java"


.method private constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static gcd(II)I
    .registers 3

    :loop
    if-eqz p1, :done
    rem-int v0, p0, p1
    move p0, p1
    move p1, v0
    goto :loop

    :done
    return p0
.end method


.method public static lcm(II)I
    .registers 4

    mul-int v0, p0, p1
    invoke-static {p0, p1}, Ldev/nexora/shield/universal/Maths;->gcd(II)I
    move-result v1
    div-int v0, v0, v1

    return v0
.end method


.method public static pow2(I)I
    .registers 2

    const/4 v0, 0x1
    shl-int v0, v0, p0

    return v0
.end method


.method public static factorial(I)I
    .registers 3

    const/4 v0, 0x1
    move v1, p0

    :loop
    if-eqz v1, :done
    mul-int v0, v0, v1
    add-int/lit8 v1, v1, -0x1
    goto :loop

    :done
    return v0
.end method


.method public static absVal(I)I
    .registers 2

    if-gez p0, :pos
    neg-int v0, p0
    return v0

    :pos
    move v0, p0
    return v0
.end method


.method public static isEven(I)Z
    .registers 2

    rem-int/lit8 v0, p0, 0x2
    if-eqz v0, :even
    const/4 v0, 0x0
    return v0

    :even
    const/4 v0, 0x1
    return v0
.end method
