# Fase 1 Grupo 2, R7 anti-overlay / anti-captura.
#
# Registered by NativeShield.install (from NexoraProvider,
# after nStart verified the signed manifest) ONLY when the
# native side reports R7 as applied for this build
# (nSecureWindowEnabled). It therefore covers every Activity
# of the protected app — not just stub activities — through
# Application.ActivityLifecycleCallbacks, on every API level
# the stub supports (the callbacks interface exists since
# API 14; no AppComponentFactory needed, so API 24-27 are
# covered too).
#
# On activity created and resumed it sets FLAG_SECURE
# (0x2000: blocks screenshots and screen recording of the
# window) and filterTouchesWhenObscured on the decor view
# (touches arriving through another app's overlay window are
# dropped — tapjacking prevention). Re-applying on resume
# covers an app that clears the flag in onCreate/onStart;
# an app that clears it later, in onResume after this
# callback or in a posted runnable, can still undo it — that
# is the honest limit of a lifecycle-callback approach, and
# R7 is opt-in precisely because it can annoy a legitimate
# user recording their own screen.
#
# Overlay *detection* is not claimed here: Android has no
# public API to enumerate other apps' overlay windows, and
# hasWindowFocus is false for legitimate reasons (permission
# dialogs, split screen), so this class prevents instead of
# detecting. The native R7 signal path
# (overlay.window_present) exists for a collector that can
# actually observe an overlay.
.class public final Ldev/nexora/shield/SecureWindowCallbacks;
.super Ljava/lang/Object;
.implements Landroid/app/Application$ActivityLifecycleCallbacks;

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method private static applySecure(Landroid/app/Activity;)V
    .registers 3
    :try_start
    invoke-virtual {p0}, Landroid/app/Activity;->getWindow()Landroid/view/Window;
    move-result-object v0
    if-eqz v0, :done
    const/16 v1, 0x2000
    invoke-virtual {v0, v1, v1}, Landroid/view/Window;->setFlags(II)V
    invoke-virtual {v0}, Landroid/view/Window;->getDecorView()Landroid/view/View;
    move-result-object v0
    const/4 v1, 0x1
    invoke-virtual {v0, v1}, Landroid/view/View;->setFilterTouchesWhenObscured(Z)V
    :done
    return-void
    :try_end
    .catch Ljava/lang/Throwable; {:try_start .. :try_end} :failed
    goto :secure_return
    :failed
    :secure_return
    return-void
.end method

.method public onActivityCreated(Landroid/app/Activity;Landroid/os/Bundle;)V
    .registers 3
    invoke-static {p1}, Ldev/nexora/shield/SecureWindowCallbacks;->applySecure(Landroid/app/Activity;)V
    return-void
.end method

.method public onActivityStarted(Landroid/app/Activity;)V
    .registers 2
    return-void
.end method

.method public onActivityResumed(Landroid/app/Activity;)V
    .registers 2
    invoke-static {p1}, Ldev/nexora/shield/SecureWindowCallbacks;->applySecure(Landroid/app/Activity;)V
    return-void
.end method

.method public onActivityPaused(Landroid/app/Activity;)V
    .registers 2
    return-void
.end method

.method public onActivityStopped(Landroid/app/Activity;)V
    .registers 2
    return-void
.end method

.method public onActivitySaveInstanceState(Landroid/app/Activity;Landroid/os/Bundle;)V
    .registers 3
    return-void
.end method

.method public onActivityDestroyed(Landroid/app/Activity;)V
    .registers 2
    return-void
.end method
