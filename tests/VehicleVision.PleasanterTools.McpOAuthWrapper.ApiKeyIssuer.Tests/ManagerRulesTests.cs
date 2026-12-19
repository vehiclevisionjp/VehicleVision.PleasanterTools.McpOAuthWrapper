using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Tests;

/// <summary>管理者の規則（TenantManagers・GroupManagerIds）は、一括発行では判定に要る値が無いため、現状の動きを固定する（#351）。</summary>
public sealed class ManagerRulesTests
{
    // 1: テナント管理者、2: グループの管理者、3: どちらでもない。管理者かどうかは、ツールへ渡る情報に含まれない。
    private static readonly UserRow[] Users =
    [
        new(1, 1, 0, false, false, false, null, 0, null, null),
        new(1, 2, 0, false, false, false, null, 0, null, null),
        new(1, 3, 0, false, false, false, null, 0, null, null)
    ];

    private static IssuePlan Plan(string connectionAccess)
    {
        var config = IssuerConfig.Parse("{\"ConnectionAccess\":" + connectionAccess + "}");
        return IssuePlanner.Plan(1, Users, new TenantRow(false, null, null), GroupDirectory.None, config.ConnectionAccess, new DateTime(2026, 1, 1), TimeZoneInfo.Utc);
    }

    [Theory]
    [InlineData("{\"Allow\":{\"TenantManagers\":true}}")]
    [InlineData("{\"Allow\":{\"GroupManagerIds\":[7]}}")]
    [InlineData("{\"Deny\":{\"TenantManagers\":true}}")]
    [InlineData("{\"Deny\":{\"GroupManagerIds\":[7]}}")]
    [InlineData("{\"Allow\":{\"UserIds\":[1,2,3]},\"Deny\":{\"TenantManagers\":true}}")]
    [InlineData("{\"Allow\":{\"TenantIds\":[1]},\"Deny\":{\"GroupManagerIds\":[7]}}")]
    public void 管理者の規則が1つでもあれば許可側でも拒否側でも全員が対象から外れる(string connectionAccess)
    {
        var plan = Plan(connectionAccess);
        Assert.Empty(plan.TargetUserIds);
        Assert.Equal(3, plan.Excluded[ExclusionReason.RuleDenied]);
    }

    [Fact]
    public void 管理者の規則がなければ通常どおり判定する()
    {
        var plan = Plan("{\"Allow\":{\"UserIds\":[1,2]}}");
        Assert.Equal([1, 2], plan.TargetUserIds);
    }
}
