.class public Ldev/nexora/shield/profile/Secrets;
.super Ljava/lang/Object;
.source "Secrets.java"

# Two literal String() getters (round 8, profile fixture): their
# literals are in the string encoder's 4..=32 range, so each getter
# is stubbed and the literal leaves the DEX when the runtime plan
# binds them — the same shape as the round-7 fixture's Secrets.


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static getApiHost()Ljava/lang/String;
    .registers 1

    const-string v0, "api.profile.nexora.dev"

    return-object v0
.end method


.method public static getToken()Ljava/lang/String;
    .registers 1

    const-string v0, "profile-fixture-token"

    return-object v0
.end method
