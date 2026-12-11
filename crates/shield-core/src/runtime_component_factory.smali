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
# Known limitation (Round 11 Fase E, fix del rewrap, 2026-12-10):
# the load used to live in attachBaseContext, which runs before
# any component is instantiated — but the rewrap needs the
# AndroidKeyStore provider, which is not ready that early (the
# probe proved it on Pedro's Redmi 14C), so the load moved to
# onCreate. A ContentProvider of the protected app itself is
# instantiated by the framework between makeApplication and
# Application.onCreate, so the factory still sees a null loader
# for it: it logs `provider-null-loader` and falls back to the
# base loader, which cannot see the packed class. An app with
# its own ContentProvider therefore needs a load point before
# onCreate; that point cannot run the rewrap, so it is a design
# decision for later, not part of this fix.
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
    .registers 6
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
    .registers 6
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
    :fallback
    invoke-super {p0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateReceiver(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/content/BroadcastReceiver;
    move-result-object v0
    return-object v0
.end method

.method public instantiateService(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Service;
    .registers 6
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
    :fallback
    invoke-super {p0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateService(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Service;
    move-result-object v0
    return-object v0
.end method
