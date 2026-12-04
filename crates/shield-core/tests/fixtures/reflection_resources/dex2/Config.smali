.class public Ldev/nexora/shield/reflect/Config;
.super Ljava/lang/Object;
.source "Config.java"

# Three literal constant getters (round 7, R3): they go through the
# constant stub in the unpacked DEX (gained references `constant`,
# `intValue`, `booleanValue`, as in the round-5/6 fixtures).


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static getRetryCount()I
    .registers 1

    const/4 v0, 0x3

    return v0
.end method


.method public static getTimeoutMs()I
    .registers 1

    const/16 v0, 0x1388

    return v0
.end method


.method public static getFeatureFlag()Z
    .registers 1

    const/4 v0, 0x1

    return v0
.end method
