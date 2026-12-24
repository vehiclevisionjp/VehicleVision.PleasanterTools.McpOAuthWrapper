using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 成功した MCP のツール呼び出しの監査（#438）の試験。
public sealed partial class BridgeFlowTests
{
    private const string AuditMarker = "MCP のツール呼び出しを中継しました";

    private static BridgeFactory AuditFactory(CapturingLogs logs, Action<BridgeOptions>? configure = null)
        => new(configure: o =>
        {
            o.AuditToolCalls = true;
            configure?.Invoke(o);
        }, configureServices: s => s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); }));

    private static HttpRequestMessage McpBody(string token, string body)
    {
        var request = McpRequest(token);
        request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        return request;
    }

    private static string CallBody(string name, string argument = "secret-argument")
        => $"{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"{name}\",\"arguments\":{{\"q\":\"{argument}\"}}}}}}";

    private static async Task<(HttpStatusCode Status, string Audit, string All)> AuditCallAsync(BridgeFactory factory, CapturingLogs logs, string body)
    {
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        using var response = await browser.SendAsync(McpBody(tokens.AccessToken, body));
        await response.Content.ReadAsStringAsync();
        var audit = string.Join("\n", logs.Messages.Where(m => m.Contains(AuditMarker)));
        var all = string.Join("\n", logs.Messages);
        Assert.DoesNotContain(tokens.AccessToken, audit);
        return (response.StatusCode, audit, all);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task 成功したツール呼び出しはツール名を監査に残し引数と資格情報は残さない(bool sse)
    {
        var logs = new CapturingLogs();
        using var factory = AuditFactory(logs, o => o.EnableSse = sse);
        var (status, audit, all) = await AuditCallAsync(factory, logs, CallBody("get_items"));
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Contains("ツール get_items、", audit);
        Assert.Contains("UserId 1、", audit);
        Assert.Contains("クライアント test-client、", audit);
        Assert.DoesNotContain("secret-argument", all);
        Assert.DoesNotContain("original-key", all);
    }

    [Theory]
    [InlineData("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}", "success")]
    [InlineData("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"isError\":true}}", "tool_error")]
    [InlineData("{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"secret-detail\"}}", "rpc_error")]
    public async Task JSONへ変換する構成では結果の区分を残し応答の内容は残さない(string reply, string expected)
    {
        var logs = new CapturingLogs();
        using var factory = AuditFactory(logs, o => o.EnableSse = false);
        factory.Upstream.ContentOverride = new StringContent("data: " + reply + "\n\n", Encoding.UTF8, "text/event-stream");
        var (status, audit, all) = await AuditCallAsync(factory, logs, CallBody("get_items"));
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Contains($"結果 {expected}、", audit);
        Assert.DoesNotContain("secret-detail", all);
    }

    [Theory]
    [InlineData("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}")]
    [InlineData("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"name\":\"tools/call\"}}")]
    public async Task ツール呼び出しでない要求は監査に残さない(string body)
    {
        var logs = new CapturingLogs();
        using var factory = AuditFactory(logs);
        var (status, audit, _) = await AuditCallAsync(factory, logs, body);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Empty(audit);
    }

    [Fact]
    public async Task 無効なら監査に残さない()
    {
        var logs = new CapturingLogs();
        using var factory = AuditFactory(logs, o => o.AuditToolCalls = false);
        var (status, audit, _) = await AuditCallAsync(factory, logs, CallBody("get_items"));
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Empty(audit);
    }

    [Fact]
    public async Task 上流が失敗した呼び出しは成功の監査に残さない()
    {
        var logs = new CapturingLogs();
        using var factory = AuditFactory(logs);
        factory.Upstream.Status = HttpStatusCode.InternalServerError;
        var (status, audit, _) = await AuditCallAsync(factory, logs, CallBody("get_items"));
        Assert.Equal(HttpStatusCode.InternalServerError, status);
        Assert.Empty(audit);
    }

    [Fact]
    public async Task 上限より大きい要求は中継を変えずに監査に残す()
    {
        var logs = new CapturingLogs();
        using var factory = AuditFactory(logs);
        var (status, audit, _) = await AuditCallAsync(factory, logs, CallBody("upload", new string('x', 3 * 1024 * 1024)));
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Contains("ツール upload、", audit);
    }

    [Theory]
    // バッチ、項目名の大文字小文字、重複、書式外のツール名、大きな項目の後ろの method。
    [InlineData("[{\"method\":\"ping\"},{\"method\":\"tools/call\",\"params\":{\"name\":\"a\"}},{\"params\":{\"name\":\"b\"},\"method\":\"tools/call\"}]", "a,b")]
    [InlineData("{\"Method\":\"Tools/Call\",\"Params\":{\"Name\":\"a\"}}", "a")]
    [InlineData("{\"method\":\"tools/call\",\"method\":\"ping\",\"params\":{\"name\":\"a\",\"name\":\"b\"}}", "a,b")]
    [InlineData("{\"method\":\"tools/call\",\"params\":{\"name\":\"bad name\\nforged\"}}", "(invalid)")]
    [InlineData("{\"method\":\"tools/call\",\"params\":{}}", "(unknown)")]
    [InlineData("not json", "(unknown)")]
    [InlineData("{\"method\":\"ping\",\"params\":{\"arguments\":{\"method\":\"tools/call\"}}}", null)]
    public void ツール呼び出しの読み取り(string body, string? expected)
        => Assert.Equal(expected, McpToolCallAudit.Describe(Encoding.UTF8.GetBytes(body), complete: true));

    [Fact]
    public void 切れた本文は呼び出しの有無が分からなければunknownにする()
    {
        Assert.Equal("(unknown)", McpToolCallAudit.Describe("{\"params\":{\"x\":\"aaaa"u8, complete: false));
        Assert.Equal("a", McpToolCallAudit.Describe("{\"method\":\"tools/call\",\"params\":{\"name\":\"a\",\"x\":\"aaaa"u8, complete: false));
    }
}
