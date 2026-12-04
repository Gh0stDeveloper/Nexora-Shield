.class public Ldev/nexora/shield/reflect/Widget;
.super Landroid/view/View;
.source "Widget.java"

# A View subclass referenced ONLY from res/layout (round 7, R4):
# never reflected, never loaded by name from code, so the rename
# renames it and the layout MUST be re-pointed to the new name.
# If the R4 linked-resource rewrite does not exist, the O.1.3 text
# gate fails the whole protect with "external Android binding in
# res/layout/reflect_main.xml needs a keep rule or linked resource
# rewrite" — that failure is the R4 signal, not a fixture defect.


.method public constructor <init>(Landroid/content/Context;)V
    .registers 2

    invoke-direct {p0, p1}, Landroid/view/View;-><init>(Landroid/content/Context;)V

    return-void
.end method


.method public constructor <init>(Landroid/content/Context;Landroid/util/AttributeSet;)V
    .registers 3

    invoke-direct {p0, p1, p2}, Landroid/view/View;-><init>(Landroid/content/Context;Landroid/util/AttributeSet;)V

    return-void
.end method


.method public paintLabel()Ljava/lang/String;
    .registers 2

    # StringBuilder, not a literal-only getter (round-6 R6.3 #4:
    # an instance literal getter trips the runtime classifier).
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "reflect-widget-label"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0

    return-object v0
.end method
