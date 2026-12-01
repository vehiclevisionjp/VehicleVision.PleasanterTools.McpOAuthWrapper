using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// API キーモードのログイン POST が、Trace ログに API キーを残さないことの試験（#238、規約 7）。
// MVC はアクションの引数の値を Trace で記録するため、引数にせずフォームから直接読む。
public sealed partial class BridgeFlowTests
{
    private static BridgeFactory TraceFactory(CapturingLogs logs, bool shared = false) => new(shared: shared, configureServices: s =>
        s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); }));

    [Fact]
    public async Task Traceログでも失敗と成功のAPIキーログインでAPIキーを記録しない()
    {
        var logs = new CapturingLogs();
        using var factory = TraceFactory(logs);
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        // 失敗（存在しないキー）。入力値は秘密として扱うため、失敗した値も記録されてはならない。
        var rejected = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "wrong-secret-key-238" });
        Assert.Contains("ログインできません", WebUtility.HtmlDecode(await rejected.Content.ReadAsStringAsync()));
        // 成功。同意、トークン交換、MCP 通信まで通す。
        var loggedIn = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "original-key", ["keyMode"] = "personal" });
        var consent = await loggedIn.Content.ReadAsStringAsync();
        Assert.Contains("name=\"ticket\"", consent);
        var approval = await PostAsync(browser, url, consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var access = System.Text.Json.JsonDocument.Parse(await token.Content.ReadAsStringAsync()).RootElement.GetProperty("access_token").GetString()!;
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal(["original-key"], factory.Upstream.Keys);

        // Trace のログが取れていること（取れていなければ 0 件の確認が無意味）。
        Assert.NotEmpty(logs.Messages);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("Executing", logText);
        Assert.DoesNotContain("original-key", logText);
        Assert.DoesNotContain("wrong-secret-key-238", logText);
    }

    [Fact]
    public async Task Traceログでも共通アカウントのAPIキーログインでAPIキーを記録しない()
    {
        var logs = new CapturingLogs();
        using var factory = TraceFactory(logs, shared: true);
        using var browser = factory.Browser();
        await GetCodeAsync(browser, shared: true);
        var logText = string.Join("\n", logs.Messages);
        Assert.NotEmpty(logs.Messages);
        Assert.DoesNotContain("original-key", logText);
        Assert.DoesNotContain("shared-key", logText);
    }
}
