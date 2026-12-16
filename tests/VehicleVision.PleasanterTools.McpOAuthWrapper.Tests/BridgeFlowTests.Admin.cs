using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

public sealed partial class BridgeFlowTests
{
    [Fact]
    public async Task 管理画面は指定グループの管理者を許可しユーザーの拒否を優先する()
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier, configure: options =>
        {
            options.Admin.Enabled = true;
            options.Admin.AccessRules.Allow.GroupManagerIds = [50];
            options.Admin.AccessRules.Deny.UserIds = [3];
        });
        factory.Sql("""
            ALTER TABLE GroupMembers ADD Admin INTEGER DEFAULT 0;
            INSERT INTO Groups (TenantId, GroupId) VALUES (1, 50);
            UPDATE Users SET DeptId = 4 WHERE UserId IN (1, 3);
            INSERT INTO GroupMembers (GroupId, DeptId, Admin) VALUES (50, 4, 1);
            """);
        using var browser = SessionBrowser(factory);
        using var allowed = await browser.GetAsync("/account/admin");
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);

        verifier.Result = new SessionResult(SessionCheck.Verified, 3, "bob", 1);
        using var deniedBob = await browser.GetAsync("/account/admin");
        Assert.Equal(HttpStatusCode.Forbidden, deniedBob.StatusCode);

        verifier.Result = Alice;
        factory.Sql("UPDATE GroupMembers SET Admin = 0 WHERE GroupId = 50;");
        using var memberOnly = await browser.GetAsync("/account/admin");
        Assert.Equal(HttpStatusCode.Forbidden, memberOnly.StatusCode);
    }

    [Theory]
    [InlineData(true, false, HttpStatusCode.OK, HttpStatusCode.Forbidden)]
    [InlineData(false, true, HttpStatusCode.Forbidden, HttpStatusCode.OK)]
    [InlineData(true, true, HttpStatusCode.Forbidden, HttpStatusCode.OK)]
    public async Task 管理画面のテナント管理者は最新の値で判定し除外を優先する(
        bool include, bool exclude, HttpStatusCode manager, HttpStatusCode ordinary)
    {
        using var factory = SessionFactory(new FakeVerifier(Alice), configure: options =>
        {
            options.Admin = new BridgeAdminOptions
            {
                Enabled = true,
                AllowedUserIds = exclude ? [1] : [],
                IncludeTenantManagers = include,
                ExcludeTenantManagers = exclude
            };
        });
        factory.Sql("ALTER TABLE Users ADD TenantManager INTEGER NULL; UPDATE Users SET TenantManager = 1 WHERE UserId = 1;");
        using var browser = SessionBrowser(factory);

        using var asManager = await browser.GetAsync("/account/admin");
        Assert.Equal(manager, asManager.StatusCode);

        factory.Sql("UPDATE Users SET TenantManager = 0 WHERE UserId = 1;");
        using var asOrdinary = await browser.GetAsync("/account/admin");
        Assert.Equal(ordinary, asOrdinary.StatusCode);

        factory.Sql("UPDATE Users SET TenantManager = NULL WHERE UserId = 1;");
        using var unknown = await browser.GetAsync("/account/admin");
        Assert.Equal(HttpStatusCode.Forbidden, unknown.StatusCode);
    }

    [Fact]
    public async Task 管理画面のレート制限はCSRFを検証して保存し次のMCP通信に適用する()
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier, configure: options =>
        {
            options.Admin = new BridgeAdminOptions { Enabled = true, AllowedUserIds = [1] };
            options.Issuer = VpResource;
            options.AllowIssuerSubPath = true;
            options.McpPath = "/";
            options.EnableSse = false;
        });
        using var browser = SessionBrowser(factory);
        var page = await browser.GetStringAsync("/vp/account/admin");
        Assert.Contains("action=\"/vp/account/admin/rate-limit\"", page);
        Assert.Contains("トークン使用量", page);
        var form = new Dictionary<string, string>
        {
            ["RateLimit.WindowSeconds"] = "60",
            ["RateLimit.PerUserPerWindow"] = "1",
            ["RateLimit.PerUserPerDay"] = "0",
            ["RateLimit.GlobalPerWindow"] = "0",
            ["RateLimit.MaxConcurrentPerUser"] = "0",
            ["RateLimit.MaxConcurrentGlobal"] = "0",
            ["RateLimit.DayTimeZoneId"] = "Asia/Tokyo"
        };
        const string action = "/vp/account/admin/rate-limit";
        using var noCsrf = await browser.PostAsync(action, new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.BadRequest, noCsrf.StatusCode);
        form["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken");
        verifier.Result = new SessionResult(SessionCheck.Verified, 3, "bob", 1);
        using var unauthorized = await browser.PostAsync(action, new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.Forbidden, unauthorized.StatusCode);
        verifier.Result = Alice;
        form["RateLimit.WindowSeconds"] = "0";
        using var invalid = await browser.PostAsync(action, new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        var limiter = factory.Services.GetRequiredService<McpRateLimiter>();
        Assert.False(limiter.IsActive);
        form["RateLimit.WindowSeconds"] = "60";
        form.Remove("RateLimit.GlobalPerWindow");
        using var incomplete = await browser.PostAsync(action, new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.BadRequest, incomplete.StatusCode);
        form["RateLimit.GlobalPerWindow"] = "0";
        using var saved = await browser.PostAsync(action, new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.Redirect, saved.StatusCode);
        Assert.StartsWith("/vp/account/admin?", saved.Headers.Location!.OriginalString);
        Assert.Contains("MCP レート制限の設定を保存しました。", await browser.GetStringAsync(saved.Headers.Location));
        Assert.True(limiter.IsActive);
        Assert.Equal(1, limiter.GetSnapshot().Limits.PerUserPerWindow);
        if (!factory.IsKvs)
        {
            var persisted = await File.ReadAllTextAsync(Path.Combine(factory.Root, "state", "mcp-rate-limit-settings.json"));
            Assert.Equal("Asia/Tokyo", JsonSerializer.Deserialize<McpRateLimitOptions>(persisted)!.DayTimeZoneId);
        }

        var token = await VpTokenAsync(browser);
        const string payload = """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""";
        const string result = """{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}""";
        factory.Upstream.ContentOverride = EventStream($"data: {result}\n\n");
        using var first = VpRequest(HttpMethod.Post, token, payload);
        using var response = await browser.SendAsync(first);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var second = VpRequest(HttpMethod.Post, token, payload);
        using var denied = await browser.SendAsync(second);
        Assert.Equal(HttpStatusCode.TooManyRequests, denied.StatusCode);
        var traffic = limiter.GetSnapshot();
        Assert.Equal(2, traffic.AuthenticatedRequests);
        Assert.Equal(1, traffic.Rejected);
        Assert.Equal(Encoding.UTF8.GetByteCount(payload) / 4, traffic.ApproximateRequestTokens);
        Assert.Equal(Encoding.UTF8.GetByteCount(result) / 4, traffic.ApproximateResponseTokens);
        Assert.Equal(0, traffic.InFlight);
    }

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
