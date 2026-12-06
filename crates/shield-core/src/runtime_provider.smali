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

    :try_start_0
    invoke-virtual {p0}, Landroid/content/ContentProvider;->getContext()Landroid/content/Context;

    move-result-object v0

    # Round 11 Paso 0, attempt 4: install the packed DEX here, before
    # the guard runs. The stub Application is the primary hook
    # (attachBaseContext calls loadPackedDex), but Phase O run
    # 47604372723 proved it does not fire in the CI boot: the
    # factory logged provider-null-loader AND activity-null-loader
    # while logcat had zero NEXORA_LOAD lines, so loadPackedDex
    # never ran at all. The guard provider is the guaranteed
    # second hook — the framework instantiates and creates every
    # provider after makeApplication and before any Activity, in
    # every protected APK — and loadPackedDex is idempotent, so
    # when the Application hook does run this call is a no-op at
    # the guard. A load failure here is caught below like any
    # other guard failure (NEXORA_GUARD_REJECTED / UNEXPECTED
    # FAILURE) and rethrown: fail-closed, never silent.
    #
    # Round 11 Paso 0, attempt 5: gate the load on
    # hasPackedDex. A guard-only APK (the JNI runtime
    # qualification APK) has NexoraProvider but no packed asset,
    # and the unconditional load threw FileNotFoundException
    # there — the provider logged UNEXPECTED_FAILURE and the
    # runtime device case failed (run 47609242049). Only a
    # missing asset skips the load; a present but corrupt asset
    # still throws out of loadPackedDex (fail-closed). After the
    # load, log NEXORA_PROVIDER:loader-null if the retained
    # loader is still null — run 47609242049 showed
    # loadPackedDex returning via the rewrapped path
    # (NEXORA_LOAD:rewrapped, no REWRAP_LOADED line, no
    # NEXORA_LOAD:installed) while the factory still saw a null
    # loader at the Activity, and this line says whether the
    # loader was already null right here, in the provider.
    # Each label below is the target of exactly one branch kind
    # (conditional or goto, never both): baksmali renders one
    # label per (offset, branch kind), so a shared label comes
    # back doubled and the staging round-trip fails.
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->hasPackedDex(Landroid/content/Context;)Z
    move-result v1
    if-nez v1, :have_packed
    const-string v1, "NexoraGuard"
    const-string v2, "NEXORA_PROVIDER:no-packed-dex"
    invoke-static {v1, v2}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    goto :install
    :have_packed
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v1
    if-eqz v1, :loader_null
    goto :install
    :loader_null
    const-string v1, "NexoraGuard"
    const-string v2, "NEXORA_PROVIDER:loader-null"
    invoke-static {v1, v2}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :install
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
