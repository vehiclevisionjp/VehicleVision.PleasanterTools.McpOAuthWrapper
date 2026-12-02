using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

internal sealed record AdminView(string Resource, bool ConnectorExport, bool ApiKeyIssuance, bool DynamicRegistration,
    McpTrafficSnapshot Traffic, McpRateLimitOptions RateLimit, bool SettingsStorageUnavailable, bool RateLimitSaved);

public sealed partial class AuthorizationController
{
    [Authorize(AuthenticationSchemes = AdminAuthenticationHandler.SchemeName)]
    [HttpGet("/account/admin", Name = "WrapperAdmin")]
    [HttpGet("/account/admin/connectors/{client}")]
    public IActionResult Admin([FromRoute] string? client, [FromServices] McpRateLimiter limiter)
    {
        if (client is null)
        {
            return AdminPage(limiter, rateLimitSaved: Request.Query["rateLimitSaved"] == "true");
        }
        if (client == "claude-code")
        {
            var config = new { mcpServers = new { pleasanter = new { type = "http", url = options.Resource } } };
            return File(JsonSerializer.SerializeToUtf8Bytes(config, new JsonSerializerOptions { WriteIndented = true }),
                "application/json", ".mcp.json");
        }

        var target = client == "claude" ? "Claude Web / Desktop" : "ChatGPT";
        var registration = client == "claude" ? "設定の「コネクタ」でカスタムコネクタを追加します。"
            : "Plugins で「Add custom MCP server」を選びます。";
        var instructions = $"""
            {target} の MCP 登録情報

            {registration}
            名前: Pleasanter
            MCP サーバー URL: {options.Resource}
            認証: OAuth（Pleasanter ログイン）

            OAuth クライアントの登録方法は、サーバー側の登録済みクライアントと許可したリダイレクト URI に合わせて選択してください。
            接続を開始したら、Pleasanter にログインして接続を許可します。
            """;
        return File(Encoding.UTF8.GetBytes(instructions), "text/plain; charset=utf-8", $"pleasanter-{client}.txt");
    }

    [Authorize(AuthenticationSchemes = AdminAuthenticationHandler.SchemeName)]
    [ValidateAntiForgeryToken]
    [HttpPost("/account/admin/rate-limit")]
    public async Task<IActionResult> SaveRateLimit([FromForm(Name = "RateLimit")] McpRateLimitOptions limits,
        [FromServices] McpRateLimiter limiter, CancellationToken cancellationToken)
    {
        foreach (var error in limits.Validate())
        {
            ModelState.AddModelError(string.Empty, error);
        }
        if (!ModelState.IsValid)
        {
            Response.StatusCode = StatusCodes.Status400BadRequest;
            return AdminPage(limiter, limits);
        }

        var settings = HttpContext.RequestServices.GetRequiredService<McpRateLimitSettings>();
        if (!await settings.SaveAsync(limits, cancellationToken))
        {
            ModelState.AddModelError(string.Empty, "設定を保存できませんでした。時間をおいてやり直してください。");
            Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return AdminPage(limiter, limits);
        }

        logger.LogInformation("管理画面から MCP レート制限設定を更新しました（UserId {UserId}）。",
            User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value);
        return RedirectToRoute("WrapperAdmin", new { rateLimitSaved = "true" });
    }

    private ViewResult AdminPage(McpRateLimiter limiter, McpRateLimitOptions? limits = null, bool rateLimitSaved = false)
    {
        var traffic = limiter.GetSnapshot();
        var settings = HttpContext.RequestServices.GetRequiredService<McpRateLimitSettings>();
        return View("Admin", new AdminView(options.Resource, options.Admin.EnableConnectorExport,
            options.PleasanterSession.AllowCreateApiKey, options.AllowDynamicClientRegistration,
            traffic, limits ?? traffic.Limits, settings.StorageUnavailable, rateLimitSaved));
    }
}
