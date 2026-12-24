using System.Net;
using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// Windows ログインのドメイン名の別名・UPN での照合（#461）の試験。本人確認は偽の認証スキーム。実際の AD・Kerberos は確認していない。
public sealed partial class BridgeFlowTests
{
    private static Action<BridgeOptions> Aliases(params string[] forms)
        => o => o.Windows.LoginIdAliases["EXAMPLE"] = [.. forms];

    private static void InsertWindowsUser(BridgeFactory factory, int userId, string loginId)
        => factory.Sql($@"INSERT INTO Users VALUES (1, {userId}, '{loginId}', NULL, 'key{userId}', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");

    private static async Task<bool> WindowsAliasReachesConsentAsync(BridgeFactory factory, string name)
    {
        using var browser = factory.Browser();
        var (result, _) = await WindowsRunAsync(browser, "Negotiate|" + name);
        using (result)
        {
            Assert.Equal(HttpStatusCode.OK, result.StatusCode);
            var body = WebUtility.HtmlDecode(await result.Content.ReadAsStringAsync());
            var reached = body.Contains("name=\"ticket\"");
            Assert.Equal(!reached, body.Contains(WindowsFailedMessage));
            return reached;
        }
    }

    [Theory]
    [InlineData("EXAMPLE\\user-b")]
    [InlineData("example\\user-b")]
    [InlineData("user-b@EXAMPLE")]
    public async Task Windowsの別名を設定するとUPNのLoginIdで照合できる(string name)
    {
        using var factory = WindowsFactory(Aliases("{account}@example.com"));
        InsertWindowsUser(factory, 11, "user-b@example.com");
        Assert.True(await WindowsAliasReachesConsentAsync(factory, name));
    }

    [Fact]
    public async Task Windowsの別名がなければUPNのLoginIdには対応付けない()
    {
        using var factory = WindowsFactory();
        InsertWindowsUser(factory, 11, "user-b@example.com");
        Assert.False(await WindowsAliasReachesConsentAsync(factory, "EXAMPLE\\user-b"));
    }

    [Fact]
    public async Task Windowsの別名は設定していないドメインには使わない()
    {
        using var factory = WindowsFactory(Aliases("{account}@example.com"));
        InsertWindowsUser(factory, 11, "user-b@example.com");
        Assert.False(await WindowsAliasReachesConsentAsync(factory, "OTHER\\user-b"));
    }

    [Fact]
    public async Task Windowsの別名で別々の利用者が当たれば拒否し同じ利用者なら通す()
    {
        using var factory = WindowsFactory(Aliases("{account}@example.com", "example.local\\{account}"));
        InsertWindowsUser(factory, 11, "EXAMPLE\\user-b");
        InsertWindowsUser(factory, 12, "user-b@example.com");
        Assert.False(await WindowsAliasReachesConsentAsync(factory, "EXAMPLE\\user-b"));
        factory.Sql("DELETE FROM Users WHERE UserId = 12;");
        Assert.True(await WindowsAliasReachesConsentAsync(factory, "EXAMPLE\\user-b"));
    }

    [Fact]
    public async Task Windowsの別名の候補が曖昧なら他の候補が当たっても拒否する()
    {
        using var factory = WindowsFactory(o =>
        {
            o.Windows.CaseInsensitive = true;
            Aliases("{account}@example.com")(o);
        });
        InsertWindowsUser(factory, 11, "EXAMPLE\\user-b");
        InsertWindowsUser(factory, 12, "user-b@example.com");
        InsertWindowsUser(factory, 13, "USER-B@example.com");
        Assert.False(await WindowsAliasReachesConsentAsync(factory, "EXAMPLE\\user-b"));
    }

    [Theory]
    [InlineData("user-b")]
    [InlineData("user-b@example.com")]
    [InlineData("{account}-{account}")]
    [InlineData("{account}{x}")]
    [InlineData(" {account}")]
    public void Windowsの別名の形が不正なら起動時に拒否する(string form)
        => Assert.Throws<InvalidOperationException>(() => new WindowsLoginOptions { LoginIdAliases = { ["EXAMPLE"] = [form] } }.Validate());

    [Fact]
    public void Windowsの別名の値が配列でなければ起動時に拒否する()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["Windows:LoginIdAliases:EXAMPLE"] = "{account}@example.com" }).Build();
        var error = Assert.Throws<InvalidOperationException>(() => WindowsLoginConfigCheck.Validate(configuration));
        Assert.DoesNotContain("example.com", error.Message);
    }
}
