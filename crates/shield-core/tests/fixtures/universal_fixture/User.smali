.class public Ldev/nexora/shield/universal/User;
.super Ljava/lang/Object;
.source "User.java"

.field private name:Ljava/lang/String;
.field private age:I


.method public constructor <init>(Ljava/lang/String;I)V
    .registers 3

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    iput-object p1, p0, Ldev/nexora/shield/universal/User;->name:Ljava/lang/String;
    iput p2, p0, Ldev/nexora/shield/universal/User;->age:I

    return-void
.end method


.method public getName()Ljava/lang/String;
    .registers 2

    iget-object v0, p0, Ldev/nexora/shield/universal/User;->name:Ljava/lang/String;

    return-object v0
.end method


.method public getAge()I
    .registers 2

    iget v0, p0, Ldev/nexora/shield/universal/User;->age:I

    return v0
.end method


.method public isAdult()Z
    .registers 3

    iget v0, p0, Ldev/nexora/shield/universal/User;->age:I
    const/16 v1, 0x12
    if-lt v0, v1, :no
    const/4 v0, 0x1
    return v0

    :no
    const/4 v0, 0x0
    return v0
.end method
