.class public final Ldev/nexora/shield/multidex/Bootstrap;
.super Ljava/lang/Object;
.source "Bootstrap.java"


.method private constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static init(Landroid/content/Context;)V
    .registers 2

    const-string v0, "bootstrap;"
    invoke-static {v0}, Ldev/nexora/shield/multidex/App;->record(Ljava/lang/String;)V

    return-void
.end method


.method public static version()I
    .registers 1

    const/4 v0, 0x7

    return v0
.end method
