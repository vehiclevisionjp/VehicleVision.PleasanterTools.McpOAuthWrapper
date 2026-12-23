using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// パスキーログインの、テナントの許可 IP アドレス（#421）。接続元は模擬で差し替える。
public sealed partial class BridgeFlowTests
{
    private static BridgeFactory PasskeyIpFactory(string peer, string[]? excluded = null, string[]? proxies = null) => new(configure: o =>
    {
        o.LoginModes = ["Passkey"];
        o.PasskeyLogin.RpId = "localhost";
        o.PasskeyLogin.IpRestrictionExcludeMembers = [.. excluded ?? []];
        o.TrustedProxyAddresses = [.. proxies ?? []];
    }, configureServices: s => s.AddTransient<IStartupFilter>(_ => new RemoteAddressFilter(peer)));

    private static async Task<bool> PasskeyAllowedAsync(BridgeFactory factory, string? contractSettings, string? forwardedFor = null)
    {
        using var browser = factory.Browser();
        if (forwardedFor is not null)
        {
            browser.DefaultRequestHeaders.Add("X-Forwarded-For", forwardedFor);
        }

        using var passkey = new FakePasskey();
        passkey.Register(factory);
        factory.Sql(contractSettings is null
            ? "UPDATE Tenants SET ContractSettings = NULL"
            : $"UPDATE Tenants SET ContractSettings = '{contractSettings}'");
        var page = await PasskeySignInAsync(browser, passkey);
        if (page.Contains("name=\"ticket\"", StringComparison.Ordinal))
        {
            return true;
        }

        // 拒否の理由は画面に出さず、ほかの失敗と同じ文言にする。
        Assert.Contains("パスキーを確認できませんでした", page);
        return false;
    }

    private static string AllowList(params string[] entries) => JsonSerializer.Serialize(new { AllowIpAddresses = entries });

    [Theory]
    [InlineData("203.0.113.7", null, true)]
    [InlineData("203.0.113.7", "", true)]
    [InlineData("203.0.113.7", "{}", true)]
    [InlineData("203.0.113.7", "{\"AllowIpAddresses\":null}", true)]
    [InlineData("203.0.113.7", "{\"AllowIpAddresses\":[]}", true)]
    // 本体が読めない設定は、制限なし。
    [InlineData("203.0.113.7", "{broken", true)]
    [InlineData("203.0.113.7", "{\"AllowIpAddresses\":\"198.51.100.0/24\"}", true)]
    [InlineData("203.0.113.7", "{\"AllowIpAddresses\":[\"203.0.113.7\"]}", true)]
    [InlineData("203.0.113.7", "{\"allowipaddresses\":[\"198.51.100.0/24\"]}", false)]
    [InlineData("203.0.113.7", "{\"AllowIpAddresses\":[\"198.51.100.0/24\",\"203.0.113.0/24\"]}", true)]
    // 読めない項目や null だけの一覧は、制限なしにしない。
    [InlineData("203.0.113.7", "{\"AllowIpAddresses\":[\"abc\"]}", false)]
    [InlineData("203.0.113.7", "{\"AllowIpAddresses\":[null]}", false)]
    [InlineData("::ffff:203.0.113.7", "{\"AllowIpAddresses\":[\"203.0.113.0/24\"]}", true)]
    [InlineData("2001:db8::7", "{\"AllowIpAddresses\":[\"2001:db8::/32\"]}", true)]
    [InlineData("2001:db8::7", "{\"AllowIpAddresses\":[\"203.0.113.0/24\"]}", false)]
    public async Task パスキーは許可IPアドレスの内だけを通す(string peer, string? contractSettings, bool allowed)
    {
        using var factory = PasskeyIpFactory(peer);
        Assert.Equal(allowed, await PasskeyAllowedAsync(factory, contractSettings));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task パスキーの接続元は信頼するプロキシの設定に従う(bool trusted, bool allowed)
    {
        using var factory = PasskeyIpFactory("10.0.0.9", proxies: trusted ? ["10.0.0.9"] : null);
        Assert.Equal(allowed, await PasskeyAllowedAsync(factory, AllowList("203.0.113.7"), forwardedFor: "203.0.113.7"));
    }

    [Theory]
    [InlineData("User1", true)]
    [InlineData("User3", false)]
    [InlineData("Dept5", true)]
    [InlineData("Dept6", false)]
    [InlineData("Group7", true)]
    // 組織としての所属と、本体が子グループから展開した行も、所属に数える。
    [InlineData("Group8", true)]
    [InlineData("Group9", false)]
    public async Task パスキーは除外する利用者なら許可IPアドレスの外でも通す(string member, bool allowed)
    {
        using var factory = PasskeyIpFactory("203.0.113.7", excluded: [member]);
        using (factory.Browser())
        {
            factory.Sql("CREATE TABLE Depts (TenantId INTEGER, DeptId INTEGER, Disabled INTEGER);"
                + "INSERT INTO Depts VALUES (1, 5, 0); INSERT INTO Depts VALUES (1, 6, 1);"
                + "UPDATE Users SET DeptId = 5 WHERE UserId = 1;"
                + "INSERT INTO Groups VALUES (1, 7, 0); INSERT INTO Groups VALUES (1, 8, 0); INSERT INTO Groups VALUES (1, 9, 1);"
                + "INSERT INTO GroupMembers VALUES (7, 0, 1, 0); INSERT INTO GroupMembers VALUES (8, 5, 0, 1);"
                + "INSERT INTO GroupMembers VALUES (9, 0, 1, 0);");
        }

        Assert.Equal(allowed, await PasskeyAllowedAsync(factory, AllowList("198.51.100.0/24")));
    }

    [Fact]
    public async Task パスキーの許可IPアドレスの列を読めなければログインさせない()
    {
        using var factory = PasskeyIpFactory("203.0.113.7");
        using var browser = factory.Browser();
        using var passkey = new FakePasskey();
        passkey.Register(factory);
        factory.Sql("ALTER TABLE Tenants DROP COLUMN ContractSettings");
        var page = await PasskeySignInAsync(browser, passkey);
        Assert.DoesNotContain("name=\"ticket\"", page);
    }

    [Theory]
    [InlineData("192.168.1.10/24", "192.168.1.200", true)]
    [InlineData(" 010.000.000.001 ", "10.0.0.1", true)]
    [InlineData("10.0.0.0/8", "11.0.0.1", false)]
    // 範囲の外の /n は 1 アドレス（/0 は全体ではない）。
    [InlineData("10.0.0.1/0", "10.0.0.1", true)]
    [InlineData("10.0.0.1/0", "10.0.0.2", false)]
    [InlineData("10.0.0.1/33", "10.0.0.2", false)]
    [InlineData("10.0.0.1/x", "10.0.0.1", false)]
    [InlineData("10.0.0.1/8/8", "10.0.0.1", false)]
    [InlineData("10.1", "10.0.0.1", false)]
    [InlineData("0x0a.0.0.1", "10.0.0.1", false)]
    [InlineData("fe80::1%1", "fe80::1", false)]
    [InlineData("2001:db8::1", "2001:db8::1", true)]
    public void 許可IPアドレスの書き方は本体と同じに読む(string entry, string source, bool contained)
        => Assert.Equal(contained, ContractIpRules.Contains([entry], IPAddress.Parse(source)));

    [Fact]
    public void 接続元が分からなければ許可IPアドレスに一致しない()
        => Assert.False(ContractIpRules.Contains(["0.0.0.0/1"], null));

    [Theory]
    [InlineData("User0")]
    [InlineData("user1")]
    [InlineData("Group")]
    [InlineData("Dept-1")]
    public void パスキーの除外する利用者の書き間違いは起動できない(string member)
    {
        var options = new PasskeyLoginOptions { RpId = "localhost", IpRestrictionExcludeMembers = [member] };
        Assert.Throws<InvalidOperationException>(() => options.Validate("http://localhost"));
    }
}
