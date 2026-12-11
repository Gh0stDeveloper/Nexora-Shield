.class public final Ldev/nexora/shield/NexoraProvider;
.super Landroid/content/ContentProvider;


# direct methods
.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Landroid/content/ContentProvider;-><init>()V

    return-void
.end method


# virtual methods
.method public delete(Landroid/net/Uri;Ljava/lang/String;[Ljava/lang/String;)I
    .registers 5

    new-instance v0, Ljava/lang/UnsupportedOperationException;

    invoke-direct {v0}, Ljava/lang/UnsupportedOperationException;-><init>()V

    throw v0
.end method

.method public getType(Landroid/net/Uri;)Ljava/lang/String;
    .registers 3

    new-instance v0, Ljava/lang/UnsupportedOperationException;

    invoke-direct {v0}, Ljava/lang/UnsupportedOperationException;-><init>()V

    throw v0
.end method

.method public insert(Landroid/net/Uri;Landroid/content/ContentValues;)Landroid/net/Uri;
    .registers 4

    new-instance v0, Ljava/lang/UnsupportedOperationException;

    invoke-direct {v0}, Ljava/lang/UnsupportedOperationException;-><init>()V

    throw v0
.end method

.method public onCreate()Z
    .registers 4

    # Round 11 Fase E, crash-catcher (Pedro's Redmi 14C,
    # 2026-12-10): install the catcher BEFORE the guard install
    # below — a failed nStart is rethrown by the catch below and
    # kills the app at provider install with no diagnostic file,
    # so the catcher must already be in place to record it. The
    # install is best-effort (its own swallow try/catch): a
    # catcher failure must never break the provider itself.
    :try_catcher
    invoke-virtual {p0}, Landroid/content/ContentProvider;->getContext()Landroid/content/Context;
    move-result-object v0
    invoke-static {v0}, Ldev/nexora/shield/CrashCatcher;->install(Landroid/content/Context;)V
    const-string v0, "provider-install"
    invoke-static {v0}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    :try_catcher_end
    .catch Ljava/lang/Throwable; {:try_catcher .. :try_catcher_end} :catcher_failed
    goto :catcher_done
    :catcher_failed
    :catcher_done
    :try_start_0
    invoke-virtual {p0}, Landroid/content/ContentProvider;->getContext()Landroid/content/Context;

    move-result-object v0

    # Round 11 Fase E, fix del rewrap (2026-12-10): this provider
    # does NOT load the packed DEX. It used to (Paso 0, attempts
    # 4/5/8: loadPackedDexIfPresent, gated on hasPackedDex, with
    # its own NoClassDefFoundError catch for guard-only APKs) —
    # but the rewrap runs inside loadPackedDex, and the
    # AndroidKeyStore provider is not ready this early in the
    # process: on Pedro's Redmi 14C the same
    # KeyGenerator.getInstance("AES", "AndroidKeyStore") fails
    # here and succeeds one second later in MainActivity.onCreate
    # (probe, 2026-12-10 17:05:12/13), so Maximum died closed
    # inside this provider on every boot. The load moved to
    # PackedApplication.onCreate — after every provider is
    # created, before any Activity launches — where the keystore
    # is ready. This provider only installs the guard
    # (NativeShield.install), which needs no keystore and no
    # packed DEX. Removing the load also removes the attempt-8
    # case: this provider no longer references PackedDexLoader
    # at all, so a guard-only APK (no packed loader class)
    # cannot throw NoClassDefFoundError here.
    invoke-static {v0}, Ldev/nexora/shield/NativeShield;->install(Landroid/content/Context;)V

    const/4 v0, 0x1

    return v0
    :try_end_9
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_9} :catch_9

    :catch_9
    move-exception v0

    instance-of v1, v0, Ljava/lang/SecurityException;

    if-nez v1, :cond_1a

    instance-of v1, v0, Ljava/lang/ExceptionInInitializerError;

    if-eqz v1, :cond_1d

    invoke-virtual {v0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object v0

    instance-of v1, v0, Ljava/lang/SecurityException;

    if-eqz v1, :cond_1d

    :cond_1a
    const-string v1, "NEXORA_GUARD_REJECTED"

    goto :goto_1f

    :cond_1d
    const-string v1, "NEXORA_GUARD_UNEXPECTED_FAILURE"

    :goto_1f
    const-string v2, "NexoraGuard"

    invoke-static {v2, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    throw v0
.end method

.method public query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;
    .registers 7

    new-instance v0, Ljava/lang/UnsupportedOperationException;

    invoke-direct {v0}, Ljava/lang/UnsupportedOperationException;-><init>()V

    throw v0
.end method

.method public update(Landroid/net/Uri;Landroid/content/ContentValues;Ljava/lang/String;[Ljava/lang/String;)I
    .registers 6

    new-instance v0, Ljava/lang/UnsupportedOperationException;

    invoke-direct {v0}, Ljava/lang/UnsupportedOperationException;-><init>()V

    throw v0
.end method
