.class public Ldev/nexora/shield/reflect/Secrets;
.super Ljava/lang/Object;
.source "Secrets.java"

# Two literal String() getters (round 7, R3): their literals are in
# the string encoder's 4..=32 range, so each getter is stubbed and
# the literal leaves the unpacked DEX — the e2e asserts exactly
# that, as in the round-5/6 fixtures.


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static getApiHost()Ljava/lang/String;
    .registers 1

    const-string v0, "api.reflect.nexora.dev"

    return-object v0
.end method


.method public static getToken()Ljava/lang/String;
    .registers 1

    const-string v0, "reflect-fixture-token"

    return-object v0
.end method
