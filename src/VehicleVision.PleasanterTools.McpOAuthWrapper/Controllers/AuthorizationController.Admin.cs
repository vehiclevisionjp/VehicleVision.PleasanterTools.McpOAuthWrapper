using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

public sealed record AdminView(string Resource, bool ConnectorExport, bool ApiKeyIssuance, bool DynamicRegistration);

public sealed partial class AuthorizationController
{
    [HttpGet("/account/admin")]
    [HttpGet("/account/admin/connectors/{client}")]
    public async Task<IActionResult> Admin([FromRoute] string? client, [FromQuery] bool returned, CancellationToken cancellationToken)
    {
        if (!options.Admin.Enabled || (client is not null && (!options.Admin.EnableConnectorExport
            || client is not ("claude-code" or "claude" or "chatgpt"))))
        {
            return NotFound();
        }

        var (session, _) = await CheckSessionAsync(cancellationToken);
        if (session.Status == SessionCheck.NotLoggedIn && !returned && client is null)
        {
            var returnPath = Request.PathBase + "/account/admin?returned=true";
            return Redirect(QueryHelpers.AddQueryString(options.PleasanterSession.LoginPath, "ReturnUrl", returnPath));
        }
        if (session.Status != SessionCheck.Verified || !options.Admin.AllowedUserIds.Contains(session.UserId))
        {
            return StatusCode(StatusCodes.Status403Forbidden);
        }
        var user = await VerifiedUserAsync(session, cancellationToken);
        if (user is null || !user.CanUseApi(options.DatabaseNow) || !(await access.CheckAsync(user, user, cancellationToken)).IsAllowed)
        {
            return StatusCode(StatusCodes.Status403Forbidden);
        }
        if (client is null)
        {
            return View("Admin", new AdminView(options.Resource, options.Admin.EnableConnectorExport,
                options.PleasanterSession.AllowCreateApiKey, options.AllowDynamicClientRegistration));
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
}
