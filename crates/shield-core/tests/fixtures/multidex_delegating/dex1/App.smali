.class public Ldev/nexora/shield/multidex/App;
.super Landroid/app/Application;
.source "App.java"

# The fixture's own Application (round 6, R2): it records the call
# order of the lifecycle entry points in a static StringBuilder, so a
# boot test can compare the order with and without protection. The
# delegating stub must forward attachBaseContext first (before the
# packed DEX is usable the delegate cannot run, so the stub loads the
# packed DEX and only then instantiates this class), then onCreate.
# attachBaseContext also calls into classes2.dex (Bootstrap) and
# onCreate calls into classes3.dex (Greeter): the fixture exercises
# cross-DEX calls from the Application itself.
.field private static order:Ljava/lang/StringBuilder;


.method static constructor <clinit>()V
    .registers 1

    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    sput-object v0, Ldev/nexora/shield/multidex/App;->order:Ljava/lang/StringBuilder;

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

    sget-object v0, Ldev/nexora/shield/multidex/App;->order:Ljava/lang/StringBuilder;
    const-string v1, "attachBaseContext;"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-static {p1}, Ldev/nexora/shield/multidex/Bootstrap;->init(Landroid/content/Context;)V

    return-void
.end method


.method public onCreate()V
    .registers 3

    invoke-super {p0}, Landroid/app/Application;->onCreate()V

    sget-object v0, Ldev/nexora/shield/multidex/App;->order:Ljava/lang/StringBuilder;
    const-string v1, "onCreate;"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-static {}, Ldev/nexora/shield/multidex/Greeter;->greet()Ljava/lang/String;
    move-result-object v0

    return-void
.end method


.method public static record(Ljava/lang/String;)V
    .registers 2

    sget-object v0, Ldev/nexora/shield/multidex/App;->order:Ljava/lang/StringBuilder;
    invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    return-void
.end method


.method public static getOrder()Ljava/lang/String;
    .registers 1

    sget-object v0, Ldev/nexora/shield/multidex/App;->order:Ljava/lang/StringBuilder;
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0

    return-object v0
.end method


.method public static resetOrder()V
    .registers 2

    sget-object v0, Ldev/nexora/shield/multidex/App;->order:Ljava/lang/StringBuilder;
    const/4 v1, 0x0
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->setLength(I)V

    return-void
.end method
