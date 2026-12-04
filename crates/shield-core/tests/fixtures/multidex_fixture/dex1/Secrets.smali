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

    const-string v0, "api.universal.nexora.dev"

    return-object v0
.end method


.method public static getToken()Ljava/lang/String;
    .registers 1

    const-string v0, "universal-fixture-token"

    return-object v0
.end method


.method public static getShieldTag()Ljava/lang/String;
    .registers 1

    const-string v0, "shield-universal-v1"

    return-object v0
.end method


.method public static getHello()Ljava/lang/String;
    .registers 1

    const-string v0, "hello-universal"

    return-object v0
.end method


.method public static fromChars([C)Ljava/lang/String;
    .registers 2

    new-instance v0, Ljava/lang/String;

    invoke-direct {v0, p0}, Ljava/lang/String;-><init>([C)V

    return-object v0
.end method
