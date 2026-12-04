.class public final Ldev/nexora/shield/universal/Config;
.super Ljava/lang/Object;
.source "Config.java"


.method private constructor <init>()V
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

    const v0, 0x7530

    return v0
.end method


.method public static getFeatureFlag()Z
    .registers 1

    const/4 v0, 0x2

    return v0
.end method


.method public static getVersionName()Ljava/lang/String;
    .registers 1

    const-string v0, "1.0-universal"

    return-object v0
.end method
