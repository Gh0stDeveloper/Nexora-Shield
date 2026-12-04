.class public final Ldev/nexora/shield/multidex/Secrets;
.super Ljava/lang/Object;
.source "Secrets.java"


.method private constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static getApiHost()Ljava/lang/String;
    .registers 1

    const-string v0, "api.multidex.nexora.dev"

    return-object v0
.end method


.method public static getToken()Ljava/lang/String;
    .registers 1

    const-string v0, "multidex-fixture-token"

    return-object v0
.end method
