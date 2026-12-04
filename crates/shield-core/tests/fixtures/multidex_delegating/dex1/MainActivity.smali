.class public Ldev/nexora/shield/multidex/MainActivity;
.super Landroid/app/Activity;
.source "MainActivity.java"


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Landroid/app/Activity;-><init>()V

    return-void
.end method


.method protected onCreate(Landroid/os/Bundle;)V
    .registers 5

    invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V

    invoke-static {}, Ldev/nexora/shield/multidex/App;->getOrder()Ljava/lang/String;
    move-result-object v0
    const/4 v1, 0x2
    const/4 v2, 0x3
    invoke-static {v1, v2}, Ldev/nexora/shield/multidex/Calc;->add(II)I
    move-result v1
    invoke-static {}, Ldev/nexora/shield/multidex/Bootstrap;->version()I
    move-result v2
    invoke-static {}, Ldev/nexora/shield/multidex/Greeter;->greet()Ljava/lang/String;
    move-result-object v0

    return-void
.end method


.method protected onStart()V
    .registers 2

    invoke-super {p0}, Landroid/app/Activity;->onStart()V

    invoke-static {}, Ldev/nexora/shield/multidex/Store;->getCount()I
    move-result v0

    return-void
.end method


.method public describe()Ljava/lang/String;
    .registers 2

    # Deliberately NOT a literal-only getter: an instance method whose
    # body is just `const-string` + `return-object` is classified
    # runtime-eligible by `protect_binding` (which checks only the
    # body shape) but then rejected by `binding_identity` (which
    # requires static), failing the whole `protect` with "runtime
    # method must be static, executable and unsynchronized" (round-6
    # finding R6.3 #4 — the classifier/selector mismatch, filed for
    # the runtime-selection owner). The R2 fixture must not trip an
    # unrelated dimension, so describe() builds its string via
    # StringBuilder instead; the instance-getter trigger stays
    # documented in TEST_LOG-round6-draft.md.
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "multidex-fixture-main"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0

    return-object v0
.end method
