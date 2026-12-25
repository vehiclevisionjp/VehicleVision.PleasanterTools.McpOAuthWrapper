using System.Net;
using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// Windows ログインモードの 2 段階目（Pleasanter 登録済みの TOTP。#416）の試験。OS／IIS の本人確認は偽の認証スキームで置き換える。
public sealed partial class BridgeFlowTests
{
    private static BridgeFactory WindowsTotpFactory(Action<BridgeOptions>? configure = null, CapturingLogs? logs = null, bool register = true)
    {
        var factory = WindowsFactory(o =>
        {
            o.Windows.Totp.Enabled = true;
            configure?.Invoke(o);
        }, logs);
        factory.Sql("ALTER TABLE Users ADD COLUMN SecretKey TEXT");
        if (register)
        {
            factory.Sql($"UPDATE Users SET SecretKey = '{TotpSecretBase32}', EnableSecretKey = 1 WHERE UserId = 10");
        }

        return factory;
    }

    [Fact]
    public async Task WindowsのTOTP登録済みの本人はコードを通ると同意からMCPまで進む()
    {
        var logs = new CapturingLogs();
        using var factory = WindowsTotpFactory(logs: logs);
        using var browser = factory.Browser();
        var totpPage = await BodyAsync((await WindowsRunAsync(browser, @"Negotiate|CORP\user-a")).Return);
        Assert.Contains("name=\"code\"", totpPage);
        Assert.Contains("Windows のパスワードはラッパーに届きません", totpPage);
        Assert.DoesNotContain("name=\"ticket\"", totpPage);

        var wrong = CurrentTotp() == "000000" ? "111111" : "000000";
        Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(browser, totpPage, wrong));

        var code = CurrentTotp();
        var consent = await TotpPostAsync(browser, totpPage, code);
        Assert.Contains("name=\"ticket\"", consent);
        await OidcMcpAsync(factory, browser, consent);
        Assert.Equal(["winkey"], factory.Upstream.Keys);
        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.DoesNotContain(code, logText);
        Assert.DoesNotContain(TotpSecretBase32, logText);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WindowsのTOTP未登録は既定では拒否し許す設定のときだけ通す(bool allow)
    {
        using var factory = WindowsTotpFactory(o => o.Windows.Totp.AllowUnregistered = allow, register: false);
        using var browser = factory.Browser();
        var body = await BodyAsync((await WindowsRunAsync(browser, @"Negotiate|CORP\user-a")).Return);
        Assert.DoesNotContain("name=\"code\"", body);
        Assert.Equal(allow, body.Contains("name=\"ticket\""));
        if (allow)
        {
            await OidcMcpAsync(factory, browser, body);
            Assert.Equal(["winkey"], factory.Upstream.Keys);
        }
    }

    [Fact]
    public void WindowsのTOTP設定の組み合わせと綴りの誤りは起動時に拒否する()
    {
        using var noMode = new BridgeFactory(configure: o => o.Windows.Totp.Enabled = true);
        Assert.Throws<InvalidOperationException>(() => noMode.Browser());
        using var onlyAllow = WindowsFactory(o => o.Windows.Totp.AllowUnregistered = true);
        Assert.Throws<InvalidOperationException>(() => onlyAllow.Browser());
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        { ["Windows:Totp:Enable"] = "true", ["Windows:Totp:AllowUnregistered"] = "yes" }).Build();
        var ex = Assert.Throws<InvalidOperationException>(() => WindowsLoginConfigCheck.Validate(config));
        Assert.Contains("Windows:Totp:Enable ", ex.Message);
        Assert.Contains("Windows:Totp:AllowUnregistered", ex.Message);
    }
}
