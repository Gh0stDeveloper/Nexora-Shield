.class public final Ldev/nexora/shield/universal/Version;
.super Ljava/lang/Object;
.source "Version.java"


.method private constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static getCode()I
    .registers 1

    const/4 v0, 0x2

    return v0
.end method


.method public static getName()Ljava/lang/String;
    .registers 1

    const-string v0, "2.0-universal"

    return-object v0
.end method


.method public static isDebug()Z
    .registers 1

    const/4 v0, 0x1

    return v0
.end method
