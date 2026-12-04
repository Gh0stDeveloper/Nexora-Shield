.class public final Ldev/nexora/shield/multidex/Text;
.super Ljava/lang/Object;
.source "Text.java"

# NOTE (round 6): the method names here deliberately avoid colliding
# with java.lang.String methods. `concat` and `isEmpty` used to be
# defined here, and the rename planner refuses a DEX where one
# member-name string binds both a renamed defined member and an
# untouched framework reference ("shared member string ID binds
# both renamed and untouched identities", linked_members.rs) — the
# whole transform then fails closed. `combine`/`blank` keep the
# fixture renameable; the planner's fail-closed rule itself is
# deliberate (phase_b pins it) and stays.


.method private constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static lengthOf(Ljava/lang/String;)I
    .registers 2

    invoke-virtual {p0}, Ljava/lang/String;->length()I

    move-result v0

    return v0
.end method


.method public static combine(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
    .registers 3

    invoke-virtual {p0, p1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    return-object v0
.end method


.method public static blank(Ljava/lang/String;)Z
    .registers 2

    invoke-virtual {p0}, Ljava/lang/String;->isEmpty()Z

    move-result v0

    return v0
.end method


.method public static startsWithA(Ljava/lang/String;)Z
    .registers 2

    const-string v0, "A"

    invoke-virtual {p0, v0}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v0

    return v0
.end method
