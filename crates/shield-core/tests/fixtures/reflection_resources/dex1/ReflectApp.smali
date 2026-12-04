.class public Ldev/nexora/shield/reflect/ReflectApp;
.super Landroid/app/Application;
.source "ReflectApp.java"

# The fixture's own Application (round 7, R2+R3): it records the
# lifecycle call order in a static StringBuilder, so a boot test can
# compare the order with and without protection. onCreate exercises
# BOTH reflection paths (literal + concatenation) on the DEX2 class
# ReflectTarget: the delegating stub must forward the lifecycle
# after the packed DEXes are loaded, and the reflected calls must
# still resolve once ReflectTarget has (not) been renamed.
.field private static order:Ljava/lang/StringBuilder;


.method static constructor <clinit>()V
    .registers 1

    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    sput-object v0, Ldev/nexora/shield/reflect/ReflectApp;->order:Ljava/lang/StringBuilder;

    return-void
.end method


.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Landroid/app/Application;-><init>()V

    return-void
.end method


.method protected attachBaseContext(Landroid/content/Context;)V
    .registers 4

    invoke-super {p0, p1}, Landroid/app/Application;->attachBaseContext(Landroid/content/Context;)V

    sget-object v0, Ldev/nexora/shield/reflect/ReflectApp;->order:Ljava/lang/StringBuilder;
    const-string v1, "attachBaseContext;"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    return-void
.end method


.method public onCreate()V
    .registers 3

    invoke-super {p0}, Landroid/app/Application;->onCreate()V

    sget-object v0, Ldev/nexora/shield/reflect/ReflectApp;->order:Ljava/lang/StringBuilder;
    const-string v1, "onCreate;"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-static {}, Ldev/nexora/shield/reflect/Reflector;->resolveByName()Ljava/lang/String;
    move-result-object v0
    invoke-static {}, Ldev/nexora/shield/reflect/Reflector;->resolveByConcat()Ljava/lang/String;
    move-result-object v0

    return-void
.end method


.method public static record(Ljava/lang/String;)V
    .registers 2

    sget-object v0, Ldev/nexora/shield/reflect/ReflectApp;->order:Ljava/lang/StringBuilder;
    invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    return-void
.end method


.method public static getOrder()Ljava/lang/String;
    .registers 1

    sget-object v0, Ldev/nexora/shield/reflect/ReflectApp;->order:Ljava/lang/StringBuilder;
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0

    return-object v0
.end method
