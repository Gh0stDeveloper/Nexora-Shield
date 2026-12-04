.class public final Ldev/nexora/shield/fixture/Secrets;
.super Ljava/lang/Object;
.source "Secrets.java"


.method private constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static getApiHost()Ljava/lang/String;
    .registers 1

    const-string v0, "api.fixture.nexora.dev"

    return-object v0
.end method


.method public static getWelcome()Ljava/lang/String;
    .registers 1

    const-string v0, "Welcome to the Nexora Shield fixture"

    return-object v0
.end method


.method public static getTokenLabel()Ljava/lang/String;
    .registers 1

    const-string v0, "fixture-token"

    return-object v0
.end method
