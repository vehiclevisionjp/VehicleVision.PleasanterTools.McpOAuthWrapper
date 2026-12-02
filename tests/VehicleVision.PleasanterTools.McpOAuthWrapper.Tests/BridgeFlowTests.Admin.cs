using System.Net;
using System.Text.Json;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

public sealed partial class BridgeFlowTests
{
    [Theory]
    [InlineData(false, false, HttpStatusCode.NotFound, HttpStatusCode.NotFound)]
    [InlineData(true, false, HttpStatusCode.OK, HttpStatusCode.NotFound)]
    [InlineData(true, true, HttpStatusCode.OK, HttpStatusCode.OK)]
    public async Task 管理画面とエクスポートを設定で切り替えられる(bool enabled, bool export, HttpStatusCode pageStatus, HttpStatusCode fileStatus)
    {
        using var factory = SessionFactory(new FakeVerifier(Alice), configure: options =>
        {
            options.Admin = new BridgeAdminOptions { Enabled = enabled, AllowedUserIds = [1], EnableConnectorExport = export };
            options.McpPath = "/vp/mcp";
        });
        using var browser = SessionBrowser(factory);
        using var page = await browser.GetAsync("/account/admin");
        Assert.Equal(pageStatus, page.StatusCode);
        using var file = await browser.GetAsync("/account/admin/connectors/claude-code");
        Assert.Equal(fileStatus, file.StatusCode);
        if (export)
        {
            Assert.Equal(".mcp.json", file.Content.Headers.ContentDisposition!.FileName!.Trim('"'));
            using var json = JsonDocument.Parse(await file.Content.ReadAsStringAsync());
            var server = json.RootElement.GetProperty("mcpServers").GetProperty("pleasanter");
            Assert.Equal("http://localhost/vp/mcp", server.GetProperty("url").GetString());
            Assert.Equal("http", server.GetProperty("type").GetString());
            Assert.Equal(2, server.EnumerateObject().Count());
            using var template = await browser.GetAsync("/account/admin/connectors/chatgpt");
            Assert.Equal("text/plain", template.Content.Headers.ContentType!.MediaType);
            Assert.Contains("http://localhost/vp/mcp", await template.Content.ReadAsStringAsync());
        }
    }

    [Fact]
    public async Task 管理画面とエクスポートは許可した本人のPleasanterセッションを要求する()
    {
        var verifier = new FakeVerifier(new SessionResult(SessionCheck.Verified, 3, "bob", 1));
        using var factory = SessionFactory(verifier, configure: options =>
        {
            options.Admin = new BridgeAdminOptions { Enabled = true, AllowedUserIds = [1], EnableConnectorExport = true };
        });
        using var anonymous = SessionBrowser(factory, null);
        using var login = await anonymous.GetAsync("/account/admin");
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.StartsWith("/users/login?ReturnUrl=", login.Headers.Location!.OriginalString);
        using var returned = await anonymous.GetAsync("/account/admin?returned=true");
        Assert.Equal(HttpStatusCode.Forbidden, returned.StatusCode);
        using var anonymousFile = await anonymous.GetAsync("/account/admin/connectors/chatgpt");
        Assert.Equal(HttpStatusCode.Forbidden, anonymousFile.StatusCode);
        using var browser = SessionBrowser(factory);
        using var denied = await browser.GetAsync("/account/admin/connectors/claude-code");
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        verifier.Result = new SessionResult(SessionCheck.Verified, 1, "bob", 1);
        using var mismatch = await browser.GetAsync("/account/admin");
        Assert.Equal(HttpStatusCode.Forbidden, mismatch.StatusCode);
    }
}
