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

    # Round 11 Fase A, fix API 24 (2026-12-11, Phase O run
    # 48750174262): on API < 28 ONLY, load the packed DEX here,
    # before the guard install. The provider used to load it on
    # every API (Paso 0, attempts 4/5/8: loadPackedDexIfPresent,
    # gated on hasPackedDex, with its own NoClassDefFoundError
    # catch for guard-only APKs) until 585b18e9 removed the load:
    # the rewrap runs inside loadPackedDex, and the AndroidKeyStore
    # provider is not ready this early in the process — on Pedro's
    # Redmi 14C the same KeyGenerator.getInstance("AES",
    # "AndroidKeyStore") fails here and succeeds one second later
    # in MainActivity.onCreate, so Maximum died closed inside this
    # provider on every boot. The load moved to
    # PackedApplication.onCreate + the factory lazy-ensure
    # (f2be141c) — but that left API 24-27 with NO load hook at
    # all: the factory (AppComponentFactory) exists only from API
    # 28, so the manifest attribute is ignored below 28, and
    # PackedApplication.onCreate's load never executes before the
    # first activity in practice (fixed4 on Pedro's phone; Phase O
    # 48750174262 logcat: zero NEXORA_LOAD lines on API 24 while
    # the exempt activity still reached NativeShield.string with
    # the image unrevealed -> NEXORA_RUNTIME_REJECTED). The
    # provider is the only hook that works on 24-27, so the load
    # is restored here, gated to SDK_INT < 28. On API 28+ the
    # provider still does NOT load (the factory covers it, and the
    # Keystore timing for Maximum stays fixed). On API < 28 only
    # Standard can exist (the profile gate refuses
    # Hardened/Maximum on minSdk 24-25), and Standard degrades on
    # a not-ready Keystore (NEXORA_REWRAP_NO_KEYSTORE, boot key)
    # instead of failing closed — exactly the green Phase O run
    # 48544514945 behaviour. A guard-only APK still cannot throw
    # NoClassDefFoundError here: the helper below catches exactly
    # that (attempt-8 case).
    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v2, 0x1c
    if-ge v1, v2, :skip_packed_load
    invoke-direct {p0, v0}, Ldev/nexora/shield/NexoraProvider;->loadPackedDexIfPresent(Landroid/content/Context;)V
    :skip_packed_load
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

# Round 11 Fase A, fix API 24 (2026-12-11): the packed-DEX load
# lives in its own method so that the NoClassDefFoundError catch is
# a single, flat try region (a nested region inside onCreate's
# Throwable region does not round-trip: baksmali splits nested
# regions into sequential ones). The method returns void; the
# caller always proceeds to the guard install. Only
# NoClassDefFoundError is caught here — a guard-only APK has no
# PackedDexLoader class at all, so the first reference to it throws
# at resolution and the handler logs
# NEXORA_PROVIDER:no-packed-loader. Any other load failure (missing
# asset is handled by hasPackedDex; a corrupt asset, a cert
# mismatch, a native error) propagates to onCreate's outer catch
# and fails closed. hasPackedDex is true only when the first unit's
# asset opens; loadPackedDex then installs the retained loader, and
# a still-null loader is logged. Called ONLY on API < 28 (see
# onCreate): on API 28+ the factory lazy-ensure owns the load and
# the provider must not touch the Keystore this early.
.method private loadPackedDexIfPresent(Landroid/content/Context;)V
    .registers 4

    :try_start_0
    invoke-static {p1}, Ldev/nexora/shield/PackedDexLoader;->hasPackedDex(Landroid/content/Context;)Z

    move-result v0

    if-nez v0, :have_packed

    const-string v0, "NexoraGuard"

    const-string v1, "NEXORA_PROVIDER:no-packed-dex"

    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    return-void

    :have_packed
    invoke-static {p1}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V

    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;

    move-result-object v0

    if-nez v0, :done

    const-string v0, "NexoraGuard"

    const-string v1, "NEXORA_PROVIDER:loader-null"

    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    :done
    return-void
    :try_end_0
    .catch Ljava/lang/NoClassDefFoundError; {:try_start_0 .. :try_end_0} :catch_0

    :catch_0
    move-exception v0

    const-string v0, "NexoraGuard"

    const-string v1, "NEXORA_PROVIDER:no-packed-loader"

    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    return-void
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
