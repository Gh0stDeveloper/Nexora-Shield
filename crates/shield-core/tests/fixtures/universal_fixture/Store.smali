.class public final Ldev/nexora/shield/universal/Store;
.super Ljava/lang/Object;
.source "Store.java"

.field public static count:I


.method private constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


.method public static getCount()I
    .registers 1

    sget v0, Ldev/nexora/shield/universal/Store;->count:I

    return v0
.end method


.method public static bump()I
    .registers 1

    sget v0, Ldev/nexora/shield/universal/Store;->count:I
    add-int/lit8 v0, v0, 0x1
    sput v0, Ldev/nexora/shield/universal/Store;->count:I

    return v0
.end method


.method public static setCount(I)V
    .registers 1

    sput p0, Ldev/nexora/shield/universal/Store;->count:I

    return-void
.end method
