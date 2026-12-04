.class public Ldev/nexora/shield/reflect/ReflectTarget;
.super Landroid/view/View;
.source "ReflectTarget.java"

# THE reflected class (round 7, R3): reached by Class.forName from
# DEX1 through both paths (literal in resolveByName, concatenation
# in resolveByConcat). It must NOT be renamed — neither its
# descriptor nor its reflected methods greet/compute — and it is
# ALSO a real View subclass referenced from res/layout: the layout
# keeps naming it unchanged, which is the "resources intact" half
# of the R4 check (the re-pointed half is Widget).
#
# greet() is a literal String() getter (its 20-char literal is
# stubbed by the string encoder like any other getter literal);
# compute(I)I is plain arithmetic. Neither body matters for the
# allowlist: what matters is that the NAMES survive.


.method public constructor <init>(Landroid/content/Context;)V
    .registers 2

    invoke-direct {p0, p1}, Landroid/view/View;-><init>(Landroid/content/Context;)V

    return-void
.end method


.method public constructor <init>(Landroid/content/Context;Landroid/util/AttributeSet;)V
    .registers 3

    invoke-direct {p0, p1, p2}, Landroid/view/View;-><init>(Landroid/content/Context;Landroid/util/AttributeSet;)V

    return-void
.end method


.method public static greet()Ljava/lang/String;
    .registers 1

    const-string v0, "reflect-target-greet"

    return-object v0
.end method


.method public static compute(I)I
    .registers 2

    add-int/lit8 v0, p0, 0x7

    return v0
.end method
