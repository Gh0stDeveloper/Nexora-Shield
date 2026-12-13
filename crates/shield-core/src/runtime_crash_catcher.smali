# Round 11 Fase E, crash-catcher (Pedro's Redmi 14C, 2026-12-10):
#
# fixed3 (head 585b18e9) dies on BOTH profiles — Standard and
# Maximum close instantly, no screenshot possible, and NO
# diagnostic file in Android/data/dev.nexora.runtime/files/
# (Pedro searched, nothing there). The rewrap path cannot do
# that: every rewrap failure is recorded in the diagnostic file
# (recordKeystoreFailure) or degrades Standard, so the crash
# happens OUTSIDE / BEFORE the rewrap path the diagnostic
# covers. The remaining unguarded kill paths are the guard
# install in NexoraProvider.onCreate (its catch logs then
# RETHROWS, so a failed nStart kills the app at provider
# install) and the unguarded throws out of loadPackedDex
# (certificateHashes, the native preload, the asset opens, the
# installs). The review could not pick one of them from code
# alone — the catcher is the instrument that will.
#
# This class is the catcher: an UncaughtExceptionHandler
# installed at the earliest point of the generated stub (the
# component factory's instantiateApplication, the stub
# Application's attachBaseContext, the provider's onCreate, and
# again at the stub Application's onCreate — all idempotent,
# all best-effort, all before the load). Before the process
# dies it writes SYNCHRONOUSLY to
# Android/data/dev.nexora.runtime/files/nexora-shield-crash.txt
# the full error: stage, process, pid, thread, exception
# type, message and the complete stack trace. Bloqueo 3
# (multiproceso): a secondary process writes its own file
# (nexora-shield-crash-vpn.txt for :vpn) so processes never
# overwrite each other's crash record; the main process
# keeps the original name. The file is separate from the
# keystore diagnostic file on purpose: the diagnostic writer
# overwrites its file on a keystore failure, which could wipe
# a crash section appended to it.
#
# The catcher only records and lets the process die as before:
# it never changes Maximum's fail-closed or Standard's
# degradation, it never touches the keystore or the rewrap, and
# it never depends on either — when no Context is available
# yet (factory install) the file path falls back to
# /proc/self/cmdline for the package name plus the public
# external files path. The write is FileOutputStream + sync +
# close, so the bytes are on storage before the process exits.
# After writing it chains to whatever default handler was
# installed before us (usually none), so the crash dialog and
# the process death behave exactly as without the catcher.
.class public Ldev/nexora/shield/CrashCatcher;
.super Ljava/lang/Object;
.implements Ljava/lang/Thread$UncaughtExceptionHandler;

.field private static installed:Z

.field private static context:Landroid/content/Context;

.field private static previousHandler:Ljava/lang/Thread$UncaughtExceptionHandler;

.field private static stage:Ljava/lang/String;

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static setStage(Ljava/lang/String;)V
    .registers 1
    sput-object p0, Ldev/nexora/shield/CrashCatcher;->stage:Ljava/lang/String;
    return-void
.end method

# Round 11 Fase E, fixed5 (Pedro's Redmi 14C, 2026-12-10):
# the component factory needs the retained Context to
# lazy-ensure the packed load when onCreate did not install
# it in time (fixed4: the launcher Activity CNFE'd because
# PackedApplication.onCreate never ran before the launch).
# install() already retains getApplicationContext() in the
# `context` static (set by attachBaseContext and by the
# provider; the factory's install(null) does not clear it),
# so this getter only exposes what is already retained. It
# never touches the keystore or the rewrap.
.method public static retainedContext()Landroid/content/Context;
    .registers 1
    sget-object v0, Ldev/nexora/shield/CrashCatcher;->context:Landroid/content/Context;
    return-object v0
.end method

.method public static install(Landroid/content/Context;)V
    .registers 4
    :try_install
    if-eqz p0, :have_context
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationContext()Landroid/content/Context;
    move-result-object v0
    sput-object v0, Ldev/nexora/shield/CrashCatcher;->context:Landroid/content/Context;
    :have_context
    sget-boolean v0, Ldev/nexora/shield/CrashCatcher;->installed:Z
    if-nez v0, :done
    const/4 v0, 0x1
    sput-boolean v0, Ldev/nexora/shield/CrashCatcher;->installed:Z
    invoke-static {}, Ljava/lang/Thread;->getDefaultUncaughtExceptionHandler()Ljava/lang/Thread$UncaughtExceptionHandler;
    move-result-object v0
    sput-object v0, Ldev/nexora/shield/CrashCatcher;->previousHandler:Ljava/lang/Thread$UncaughtExceptionHandler;
    new-instance v0, Ldev/nexora/shield/CrashCatcher;
    invoke-direct {v0}, Ldev/nexora/shield/CrashCatcher;-><init>()V
    invoke-static {v0}, Ljava/lang/Thread;->setDefaultUncaughtExceptionHandler(Ljava/lang/Thread$UncaughtExceptionHandler;)V
    :done
    return-void
    :try_install_end
    .catch Ljava/lang/Throwable; {:try_install .. :try_install_end} :install_failed
    goto :install_done
    :install_failed
    :install_done
    return-void
.end method

.method public uncaughtException(Ljava/lang/Thread;Ljava/lang/Throwable;)V
    .registers 5
    :try_catch
    invoke-static {p1, p2}, Ldev/nexora/shield/CrashCatcher;->writeCrashFile(Ljava/lang/Thread;Ljava/lang/Throwable;)V
    :try_catch_end
    .catch Ljava/lang/Throwable; {:try_catch .. :try_catch_end} :write_failed
    goto :write_done
    :write_failed
    :write_done
    sget-object v0, Ldev/nexora/shield/CrashCatcher;->previousHandler:Ljava/lang/Thread$UncaughtExceptionHandler;
    if-eqz v0, :done
    invoke-interface {v0, p1, p2}, Ljava/lang/Thread$UncaughtExceptionHandler;->uncaughtException(Ljava/lang/Thread;Ljava/lang/Throwable;)V
    :done
    return-void
.end method

.method private static writeCrashFile(Ljava/lang/Thread;Ljava/lang/Throwable;)V
    .registers 9
    :try_write
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "nexora-shield crash\n"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "date: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    new-instance v1, Ljava/util/Date;
    invoke-direct {v1}, Ljava/util/Date;-><init>()V
    invoke-virtual {v1}, Ljava/util/Date;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\ndevice: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    sget-object v1, Landroid/os/Build;->MANUFACTURER:Ljava/lang/String;
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, " "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    sget-object v1, Landroid/os/Build;->MODEL:Ljava/lang/String;
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nandroid_sdk: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nstage: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    sget-object v1, Ldev/nexora/shield/CrashCatcher;->stage:Ljava/lang/String;
    if-eqz v1, :no_stage
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    goto :have_stage
    :no_stage
    const-string v1, "unknown"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    :have_stage
    const-string v1, "\nprocess: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-static {}, Ldev/nexora/shield/CrashCatcher;->crashProcessName()Ljava/lang/String;
    move-result-object v1
    if-eqz v1, :no_process
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    goto :have_process
    :no_process
    const-string v1, "unknown"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    :have_process
    const-string v1, "\npid: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-static {}, Landroid/os/Process;->myPid()I
    move-result v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nthread: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {p0}, Ljava/lang/Thread;->getName()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nexception: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {p1}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\n"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-static {p1}, Landroid/util/Log;->getStackTraceString(Ljava/lang/Throwable;)Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-static {}, Ldev/nexora/shield/CrashCatcher;->crashFile()Ljava/io/File;
    move-result-object v1
    if-eqz v1, :done
    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
    move-result-object v0
    new-instance v2, Ljava/io/FileOutputStream;
    invoke-direct {v2, v1}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    invoke-virtual {v2, v0}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {v2}, Ljava/io/FileOutputStream;->getFD()Ljava/io/FileDescriptor;
    move-result-object v0
    invoke-virtual {v0}, Ljava/io/FileDescriptor;->sync()V
    invoke-virtual {v2}, Ljava/io/FileOutputStream;->close()V
    :done
    return-void
    :try_write_end
    .catch Ljava/lang/Throwable; {:try_write .. :try_write_end} :write_failed
    goto :write_done
    :write_failed
    :write_done
    return-void
.end method

# Bloqueo 3 (multiproceso): the crash file name carries
# the process — nexora-shield-crash.txt in the main
# process (unchanged), nexora-shield-crash-<suffix>.txt
# in a secondary one (:vpn -> nexora-shield-crash-vpn.txt;
# a global process name is used whole) — so two processes
# crashing never overwrite each other's record. The
# package argument (null when no Context yet) is how a
# global process name is told apart from the main one.
.method private static crashFileName(Ljava/lang/String;)Ljava/lang/String;
    .registers 6
    invoke-static {}, Ldev/nexora/shield/CrashCatcher;->crashProcessName()Ljava/lang/String;
    move-result-object v0
    if-eqz v0, :default_name
    const/16 v1, 0x3a
    invoke-virtual {v0, v1}, Ljava/lang/String;->indexOf(I)I
    move-result v1
    if-gez v1, :colon_suffix
    if-eqz p0, :default_name
    invoke-virtual {v0, p0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v1
    if-nez v1, :default_name
    goto :build_name
    :colon_suffix
    add-int/lit8 v1, v1, 0x1
    invoke-virtual {v0, v1}, Ljava/lang/String;->substring(I)Ljava/lang/String;
    move-result-object v0
    :build_name
    const/16 v1, 0x3a
    const/16 v2, 0x5f
    invoke-virtual {v0, v1, v2}, Ljava/lang/String;->replace(CC)Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "nexora-shield-crash-"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, ".txt"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    return-object v0
    :default_name
    const-string v0, "nexora-shield-crash.txt"
    return-object v0
.end method

.method private static crashFile()Ljava/io/File;
    .registers 5
    :try_file
    sget-object v0, Ldev/nexora/shield/CrashCatcher;->context:Landroid/content/Context;
    if-eqz v0, :no_context
    invoke-virtual {v0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v3
    const/4 v1, 0x0
    invoke-virtual {v0, v1}, Landroid/content/Context;->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;
    move-result-object v0
    if-eqz v0, :no_context
    invoke-static {v3}, Ldev/nexora/shield/CrashCatcher;->crashFileName(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    new-instance v1, Ljava/io/File;
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    return-object v1
    :no_context
    invoke-static {}, Ldev/nexora/shield/CrashCatcher;->crashProcessName()Ljava/lang/String;
    move-result-object v0
    if-eqz v0, :done
    # cmdline is the PROCESS name (com.example:vpn), not
    # the package: the fallback path needs the package, so
    # strip the :suffix before building Android/data/<pkg>.
    const/16 v1, 0x3a
    invoke-virtual {v0, v1}, Ljava/lang/String;->indexOf(I)I
    move-result v1
    if-ltz v1, :have_package
    const/4 v2, 0x0
    invoke-virtual {v0, v2, v1}, Ljava/lang/String;->substring(II)Ljava/lang/String;
    move-result-object v0
    :have_package
    invoke-static {}, Landroid/os/Environment;->getExternalStorageDirectory()Ljava/io/File;
    move-result-object v1
    if-eqz v1, :done
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    const-string v3, "Android/data/"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, "/files"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v2
    new-instance v3, Ljava/io/File;
    invoke-direct {v3, v1, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-virtual {v3}, Ljava/io/File;->mkdirs()Z
    invoke-static {v0}, Ldev/nexora/shield/CrashCatcher;->crashFileName(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    new-instance v1, Ljava/io/File;
    invoke-direct {v1, v3, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    return-object v1
    :done
    const/4 v0, 0x0
    return-object v0
    :try_file_end
    .catch Ljava/lang/Throwable; {:try_file .. :try_file_end} :file_failed
    goto :file_done
    :file_failed
    :file_done
    const/4 v0, 0x0
    return-object v0
.end method

# The process name from /proc/self/cmdline (com.example
# in the main process, com.example:vpn in a secondary
# one), or null when it cannot be read.
.method private static crashProcessName()Ljava/lang/String;
    .registers 5
    :try_name
    new-instance v0, Ljava/io/FileInputStream;
    const-string v1, "/proc/self/cmdline"
    invoke-direct {v0, v1}, Ljava/io/FileInputStream;-><init>(Ljava/lang/String;)V
    const/16 v1, 0x100
    new-array v1, v1, [B
    invoke-virtual {v0, v1}, Ljava/io/FileInputStream;->read([B)I
    move-result v2
    invoke-virtual {v0}, Ljava/io/FileInputStream;->close()V
    if-lez v2, :done
    const/4 v3, 0x0
    :scan
    if-ge v3, v2, :have_len
    aget-byte v4, v1, v3
    if-eqz v4, :have_len
    add-int/lit8 v3, v3, 0x1
    goto :scan
    :have_len
    if-eqz v3, :done
    new-instance v0, Ljava/lang/String;
    const/4 v2, 0x0
    invoke-direct {v0, v1, v2, v3}, Ljava/lang/String;-><init>([BII)V
    return-object v0
    :done
    const/4 v0, 0x0
    return-object v0
    :try_name_end
    .catch Ljava/lang/Throwable; {:try_name .. :try_name_end} :name_failed
    goto :name_done
    :name_failed
    :name_done
    const/4 v0, 0x0
    return-object v0
.end method
