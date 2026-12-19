using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

public sealed class PleasanterSessionPolicyTests
{
    [Fact]
    public async Task ORでも確認済みの対象テナントだけを通す()
    {
        var bridge = new BridgeOptions
        {
            TenantId = 1,
            PleasanterSession = new() { TenantManagerOrLoginPolicy = true }
        };
        using var client = new PleasanterSsoClient(new PleasanterSsoOptions { BaseUrl = new Uri("https://pleasanter.invalid/") });
        var session = new SessionResult(SessionCheck.Verified, 42, "admin", 1) { TenantManager = true };

        Assert.True(await PleasanterSessionPolicy.AllowsAsync(bridge, client, [], session, null, default));
        Assert.False(await PleasanterSessionPolicy.AllowsAsync(bridge, client, [], session with { TenantId = 2 }, null, default));
        Assert.False(await PleasanterSessionPolicy.AllowsAsync(bridge, client, [], session with { TenantManager = null }, null, default));
    }

    [Fact]
    public async Task 特権ユーザーの判定はテナントとログインIDを照合する()
    {
        var bridge = new BridgeOptions
        {
            TenantId = 1,
            PleasanterSession = new() { RequireTenantManager = true, PrivilegedTenantId = 1, PrivilegedUsers = ["admin"] }
        };
        using var client = new PleasanterSsoClient(new PleasanterSsoOptions { BaseUrl = new Uri("https://pleasanter.invalid/") });
        var session = new SessionResult(SessionCheck.Verified, 42, "admin", 1);

        Assert.True(await PleasanterSessionPolicy.AllowsAsync(bridge, client, [], session, null, default));
        Assert.False(await PleasanterSessionPolicy.AllowsAsync(bridge, client, [], session with { LoginId = "Admin" }, null, default));
        Assert.False(await PleasanterSessionPolicy.AllowsAsync(bridge, client, [], session with { TenantId = null }, null, default));
    }
}
