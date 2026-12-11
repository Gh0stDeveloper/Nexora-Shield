# Round 11 Paso 0, mechanism A (Pedro's choice, 2026-12-05):
# AppComponentFactory (API 28+) that instantiates the manifest's
# components from the PACKED dex instead of the base DEX.
#
# Why this class exists: the system instantiates Activities (and
# services, receivers, providers) with the APK's base
# PathClassLoader, which only sees the stub DEX — the renamed
# launcher Activity lives only in the packed classes.dat, so the
# launch died with ClassNotFoundException (Phase O run
# 47582863573). The factory is declared in the manifest
# (android:appComponentFactory) and lives in the stub DEX, so the
# system CAN load it; its instantiate* methods then load the
# component class from PackedDexLoader.packedClassLoader() — the
# loader the stub Application installed in onCreate, before any
# Activity is instantiated (the framework calls Application
# onCreate after every provider is created and before the first
# Activity launches).
#
# That last parenthetical turned out to be FALSE on Pedro's
# Redmi 14C / Android 16 (fixed4, 2026-12-10): BOTH profiles
# died with ClassNotFoundException of the launcher Activity and
# the crash file's stage was still "provider-install" — the
# loader was never installed because PackedApplication.onCreate
# did not run before the launch. So since fixed5 the factory
# itself guarantees the load (option A): when
# packedClassLoader() is null, instantiateActivity /
# instantiateReceiver / instantiateService call
# PackedDexLoader.loadPackedDex(CrashCatcher.retainedContext())
# and retry loadClass, with setStage("factory-load") for
# observability. The onCreate load stays the primary path — the
# factory load is an idempotent safety net (the loader's
# if-nez guard makes a second load a no-op). It runs at launch
# time, when the keystore is already ready (the probe proved it
# OK in MainActivity.onCreate), so it does not reintroduce the
# keystore timing bug that moved the load out of the provider.
#
# instantiateProvider does NOT lazy-ensure, on purpose:
# providers are instantiated BEFORE Application.onCreate, when
# the keystore is provably NOT ready yet (the same probe fails
# in NexoraProvider.onCreate). A load attempted there would
# fail-closed Maximum with SecurityException before onCreate
# ever runs — and on Standard it would install the loader with
# the boot key, so the rewrap would never seal the copies for
# later boots. The provider keeps the old null-loader fallback
# (log + super); an app's own ContentProvider still needs a
# load point before onCreate, which is a design decision for
# later, not part of this fix.
#
# API < 28 is NOT covered by this factory at all:
# AppComponentFactory exists only from API 28, so the manifest
# attribute is ignored below 28 (proven by Phase O run
# 48750174262: zero NEXORA_FACTORY lines on API 24 while the
# exempt activity reached NativeShield.string with the image
# unrevealed). On API 24-27 the load hook is NexoraProvider
# itself: its onCreate loads the packed DEX when SDK_INT < 28
# (see runtime_provider.smali) — the only hook that works there,
# and safe because on API < 28 only Standard can exist (the
# profile gate refuses Hardened/Maximum on minSdk 24-25) and
# Standard degrades on a not-ready Keystore instead of failing
# closed. On API 28+ the provider does NOT load (Keystore timing
# for Maximum); the factory above owns the load there.
#
# Fail-closed in the factory: PackedDexLoader.FAIL_CLOSED is
# baked per profile (0x1 Maximum, 0x0 Standard — the same
# require_hardware_keystore that feeds rewrap_loader_smali).
# When the lazy load throws and FAIL_CLOSED is true, the
# factory RETHROWS instead of falling back to the base loader
# (better not to start than to start unprotected); when it is
# false, the factory falls back to invoke-super (degraded
# start, as the Standard contract mandates). The same rule
# applies when there is no retained Context to load with.
#
# No reflection over hidden APIs: the delegation is exactly what
# AppComponentFactory's own default implementation does —
# ClassLoader.loadClass(name) + Class.newInstance() — only with
# the packed loader instead of the base loader the framework
# passes in. Nothing here touches the base loader's internals or
# any hidden field/method. A class the packed loader does not know
# (a stub-DEX class such as NexoraProvider, reached through the
# packed loader's parent chain, or any class on a device where the
# packed DEX is not installed yet) falls back to the framework's
# default implementation via super — the fallback only covers
# ClassNotFoundException; a real load failure (VerifyError, a
# constructor that throws) propagates and fails closed, never
# silently downgrades to the base loader.
#
# instantiateApplication is NOT delegated: the manifest's
# android:name is the stub PackedApplication itself (base DEX),
# and the framework calls instantiateApplication BEFORE
# Application.onCreate — the packed loader does not exist yet
# at that point — so the default implementation (load from the
# base loader) is the correct one.
#
# Each delegating method spells the shared fallback offset with
# TWO labels — `:cond` for the null-loader branch and `:catch`
# for the handler, both defined at the fallback block — because
# that is how baksmali renders it, and the staging round-trip
# check compares label order: a single shared name normalizes
# differently on the two sides (its first appearance is the
# branch in the source but the catch directive in the
# disassembly), and the run fails closed on the mismatch.
#
# Fallback diagnostics (Round 11 Paso 0, attempt 3): each method
# logs WHY it fell back to the framework default — `null-loader`
# when PackedDexLoader.packedClassLoader() returned null (the
# packed DEX was never installed in this process) or `<kind>-cnfe`
# when the packed loader did not know the class — through
# logFactory (tag NexoraGuard). The two reasons land on different
# labels (`:catch` logs then `goto :fallback`; `:cond` logs then
# falls through) so the log tells them apart in logcat.
.class public Ldev/nexora/shield/PackedComponentFactory;
.super Landroid/app/AppComponentFactory;

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Landroid/app/AppComponentFactory;-><init>()V
    return-void
.end method

.method private static logFactory(Ljava/lang/String;)V
    .registers 3
    const-string v0, "NexoraGuard"
    invoke-static {v0, p0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method

.method public instantiateActivity(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Activity;
    .registers 7
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    if-eqz v0, :cond
    :try_start
    invoke-virtual {v0, p2}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/app/Activity;
    return-object v0
    :try_end
    .catch Ljava/lang/ClassNotFoundException; {:try_start .. :try_end} :catch
    :catch
    const-string v1, "NEXORA_FACTORY:activity-cnfe"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    goto :fallback
    :cond
    const-string v1, "NEXORA_FACTORY:activity-null-loader"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    # Round 11 Fase E, fixed5 (Pedro's Redmi 14C, 2026-12-10):
    # onCreate did not install the loader before the launch
    # (fixed4: stage stuck at "provider-install", launcher
    # Activity CNFE'd), so the factory guarantees the load
    # itself, with the retained Context, and retries. This runs
    # at launch time, when the keystore is ready — never before
    # onCreate. A load failure fails closed on Maximum
    # (FAIL_CLOSED: rethrow, no base-loader fallback) and
    # degrades to the fallback on Standard.
    const-string v1, "factory-load"
    invoke-static {v1}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    invoke-static {}, Ldev/nexora/shield/CrashCatcher;->retainedContext()Landroid/content/Context;
    move-result-object v1
    if-eqz v1, :cannot_load
    :try_lazy
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
    :try_lazy_end
    .catch Ljava/lang/Throwable; {:try_lazy .. :try_lazy_end} :lazy_failed
    goto :retry
    :lazy_failed
    move-exception v1
    sget-boolean v2, Ldev/nexora/shield/PackedDexLoader;->FAIL_CLOSED:Z
    if-eqz v2, :fallback_cond
    throw v1
    :retry
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    if-eqz v0, :cannot_load
    :try_retry
    invoke-virtual {v0, p2}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/app/Activity;
    return-object v0
    :try_retry_end
    .catch Ljava/lang/ClassNotFoundException; {:try_retry .. :try_retry_end} :catch_retry
    :catch_retry
    const-string v1, "NEXORA_FACTORY:activity-cnfe"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    goto :fallback
    :cannot_load
    sget-boolean v1, Ldev/nexora/shield/PackedDexLoader;->FAIL_CLOSED:Z
    if-eqz v1, :fallback_cond
    new-instance v1, Ljava/lang/RuntimeException;
    const-string v2, "packed DEX not installed: factory lazy load unavailable"
    invoke-direct {v1, v2}, Ljava/lang/RuntimeException;-><init>(Ljava/lang/String;)V
    throw v1
    # One label must never be the target of two branch kinds:
    # baksmali emits one label per (offset, branch kind), so the
    # shared fallback offset carries two labels — :fallback for
    # the gotos, :fallback_cond for the conditional branches —
    # defined cond-first, the order baksmali emits them.
    :fallback_cond
    :fallback
    invoke-super {p0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateActivity(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Activity;
    move-result-object v0
    return-object v0
.end method

.method public instantiateApplication(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/app/Application;
    .registers 4
    # Round 11 Fase E, crash-catcher (Pedro's Redmi 14C,
    # 2026-12-10): install the catcher BEFORE super loads the
    # Application class — this is the earliest framework entry
    # into stub code (the framework calls it before
    # attachBaseContext and before any provider), so a
    # verification or load failure of PackedApplication itself
    # is still recorded. No Context exists yet, so install runs
    # with null: the handler is set and the file path falls back
    # to /proc/self/cmdline + external storage until
    # attachBaseContext supplies a Context. Best-effort (its own
    # swallow try/catch): a catcher failure must never break the
    # instantiation.
    :try_catcher
    const/4 v0, 0x0
    invoke-static {v0}, Ldev/nexora/shield/CrashCatcher;->install(Landroid/content/Context;)V
    const-string v0, "factory"
    invoke-static {v0}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    :try_catcher_end
    .catch Ljava/lang/Throwable; {:try_catcher .. :try_catcher_end} :catcher_failed
    goto :catcher_done
    :catcher_failed
    :catcher_done
    invoke-super {p0, p1, p2}, Landroid/app/AppComponentFactory;->instantiateApplication(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/app/Application;
    move-result-object v0
    return-object v0
.end method

# instantiateProvider does NOT lazy-ensure the load (fixed5):
# providers are instantiated BEFORE Application.onCreate, when
# the keystore is provably not ready yet (the probe fails in
# NexoraProvider.onCreate). A load attempted here would
# fail-closed Maximum before onCreate ever runs, and on
# Standard it would install the loader with the boot key so the
# rewrap would never seal the copies. It keeps the old
# null-loader fallback (log + super); NexoraProvider itself
# lives in the stub DEX and is unaffected.
.method public instantiateProvider(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/content/ContentProvider;
    .registers 5
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    if-eqz v0, :cond
    :try_start
    invoke-virtual {v0, p2}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/content/ContentProvider;
    return-object v0
    :try_end
    .catch Ljava/lang/ClassNotFoundException; {:try_start .. :try_end} :catch
    :catch
    const-string v1, "NEXORA_FACTORY:provider-cnfe"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    goto :fallback
    :cond
    const-string v1, "NEXORA_FACTORY:provider-null-loader"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    :fallback
    invoke-super {p0, p1, p2}, Landroid/app/AppComponentFactory;->instantiateProvider(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/content/ContentProvider;
    move-result-object v0
    return-object v0
.end method

.method public instantiateReceiver(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/content/BroadcastReceiver;
    .registers 7
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    if-eqz v0, :cond
    :try_start
    invoke-virtual {v0, p2}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/content/BroadcastReceiver;
    return-object v0
    :try_end
    .catch Ljava/lang/ClassNotFoundException; {:try_start .. :try_end} :catch
    :catch
    const-string v1, "NEXORA_FACTORY:receiver-cnfe"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    goto :fallback
    :cond
    const-string v1, "NEXORA_FACTORY:receiver-null-loader"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    # Fixed5 lazy-ensure (same as instantiateActivity): the
    # factory guarantees the load with the retained Context and
    # retries; a load failure rethrows on Maximum (FAIL_CLOSED)
    # and falls back on Standard.
    const-string v1, "factory-load"
    invoke-static {v1}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    invoke-static {}, Ldev/nexora/shield/CrashCatcher;->retainedContext()Landroid/content/Context;
    move-result-object v1
    if-eqz v1, :cannot_load
    :try_lazy
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
    :try_lazy_end
    .catch Ljava/lang/Throwable; {:try_lazy .. :try_lazy_end} :lazy_failed
    goto :retry
    :lazy_failed
    move-exception v1
    sget-boolean v2, Ldev/nexora/shield/PackedDexLoader;->FAIL_CLOSED:Z
    if-eqz v2, :fallback_cond
    throw v1
    :retry
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    if-eqz v0, :cannot_load
    :try_retry
    invoke-virtual {v0, p2}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/content/BroadcastReceiver;
    return-object v0
    :try_retry_end
    .catch Ljava/lang/ClassNotFoundException; {:try_retry .. :try_retry_end} :catch_retry
    :catch_retry
    const-string v1, "NEXORA_FACTORY:receiver-cnfe"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    goto :fallback
    :cannot_load
    sget-boolean v1, Ldev/nexora/shield/PackedDexLoader;->FAIL_CLOSED:Z
    if-eqz v1, :fallback_cond
    new-instance v1, Ljava/lang/RuntimeException;
    const-string v2, "packed DEX not installed: factory lazy load unavailable"
    invoke-direct {v1, v2}, Ljava/lang/RuntimeException;-><init>(Ljava/lang/String;)V
    throw v1
    # Shared fallback offset: two labels, one per branch kind
    # (see instantiateActivity) — :fallback_cond first, the
    # order baksmali emits them.
    :fallback_cond
    :fallback
    invoke-super {p0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateReceiver(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/content/BroadcastReceiver;
    move-result-object v0
    return-object v0
.end method

.method public instantiateService(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Service;
    .registers 7
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    if-eqz v0, :cond
    :try_start
    invoke-virtual {v0, p2}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/app/Service;
    return-object v0
    :try_end
    .catch Ljava/lang/ClassNotFoundException; {:try_start .. :try_end} :catch
    :catch
    const-string v1, "NEXORA_FACTORY:service-cnfe"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    goto :fallback
    :cond
    const-string v1, "NEXORA_FACTORY:service-null-loader"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    # Fixed5 lazy-ensure (same as instantiateActivity): the
    # factory guarantees the load with the retained Context and
    # retries; a load failure rethrows on Maximum (FAIL_CLOSED)
    # and falls back on Standard.
    const-string v1, "factory-load"
    invoke-static {v1}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    invoke-static {}, Ldev/nexora/shield/CrashCatcher;->retainedContext()Landroid/content/Context;
    move-result-object v1
    if-eqz v1, :cannot_load
    :try_lazy
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
    :try_lazy_end
    .catch Ljava/lang/Throwable; {:try_lazy .. :try_lazy_end} :lazy_failed
    goto :retry
    :lazy_failed
    move-exception v1
    sget-boolean v2, Ldev/nexora/shield/PackedDexLoader;->FAIL_CLOSED:Z
    if-eqz v2, :fallback_cond
    throw v1
    :retry
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    if-eqz v0, :cannot_load
    :try_retry
    invoke-virtual {v0, p2}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/app/Service;
    return-object v0
    :try_retry_end
    .catch Ljava/lang/ClassNotFoundException; {:try_retry .. :try_retry_end} :catch_retry
    :catch_retry
    const-string v1, "NEXORA_FACTORY:service-cnfe"
    invoke-static {v1}, Ldev/nexora/shield/PackedComponentFactory;->logFactory(Ljava/lang/String;)V
    goto :fallback
    :cannot_load
    sget-boolean v1, Ldev/nexora/shield/PackedDexLoader;->FAIL_CLOSED:Z
    if-eqz v1, :fallback_cond
    new-instance v1, Ljava/lang/RuntimeException;
    const-string v2, "packed DEX not installed: factory lazy load unavailable"
    invoke-direct {v1, v2}, Ljava/lang/RuntimeException;-><init>(Ljava/lang/String;)V
    throw v1
    # Shared fallback offset: two labels, one per branch kind
    # (see instantiateActivity) — :fallback_cond first, the
    # order baksmali emits them.
    :fallback_cond
    :fallback
    invoke-super {p0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateService(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Service;
    move-result-object v0
    return-object v0
.end method
