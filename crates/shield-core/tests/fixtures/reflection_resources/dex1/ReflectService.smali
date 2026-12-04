.class public Ldev/nexora/shield/reflect/ReflectService;
.super Landroid/app/Service;
.source "ReflectService.java"

# The fixture's own Service (round 7, R4): a manifest component
# whose android:name must survive the manifest alias pass — renamed
# in the DEX, re-pointed in the manifest — and whose onCreate calls
# across DEXes (DEX1 -> Store in DEX2).


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Landroid/app/Service;-><init>()V

    return-void
.end method


.method public onCreate()V
    .registers 1

    invoke-super {p0}, Landroid/app/Service;->onCreate()V
    invoke-static {}, Ldev/nexora/shield/reflect/Store;->bumpTally()I
    move-result v0

    return-void
.end method


.method public onBind(Landroid/content/Intent;)Landroid/os/IBinder;
    .registers 2

    const/4 v0, 0x0

    return-object v0
.end method
