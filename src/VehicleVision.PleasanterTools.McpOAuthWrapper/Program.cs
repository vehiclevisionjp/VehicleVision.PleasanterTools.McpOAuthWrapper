using OpenIddict.Validation.AspNetCore;
using VehicleVision.PleasanterTools.McpOAuthWrapper;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddLocalization(options => options.ResourcesPath = "Resources");
builder.Services.Configure<Microsoft.AspNetCore.Builder.RequestLocalizationOptions>(options =>
{
    string[] languages = ["ja", "en", "zh", "de", "ko", "es", "vi"];
    options.SetDefaultCulture("ja").AddSupportedCultures(languages).AddSupportedUICultures(languages);
});
builder.Services.AddProblemDetails();
builder.Services.AddHealthChecks();
var general = new ConfigurationBuilder().SetBasePath(builder.Environment.ContentRootPath)
    .AddJsonFile("App_Data/Parameters/General.json", optional: true)
    .AddEnvironmentVariables("MCP_GENERAL_").Build();
var bridge = BridgeOptionsLoader.Load(general);
if (bridge.Enabled)
{
    AccessRulesConfigCheck.Validate(general);
    LegacyAccessRulesConfigCheck.Validate(general);
    SharedApiKeyConfigCheck.Validate(general);
    OidcConfigCheck.Validate(general);
    BearerTokenConfigCheck.Validate(general);
    IdentityProvidersConfigCheck.Validate(general);
    IdpAttributeAccessConfigCheck.ValidateScope(general);
    WindowsLoginConfigCheck.Validate(general);
    TotpConfigCheck.Validate(general);
    SamlConfigCheck.Validate(general);
    McpRateLimitConfigCheck.Validate(general);
    TrustedProxySettings.ValidateRaw(general);
    GeneralConfigCheck.Validate(general);
    PasswordLoginConfigCheck.Validate(general);
    PasskeyLoginConfigCheck.Validate(general);
    PleasanterSessionConfigCheck.Validate(general);
    AdminConfigCheck.Validate(general);
    // 秘密（自動発行の書き込み用の接続文字列・HMAC の秘密、クライアントシークレット）が General.json に書かれていないかを、ファイルだけの設定で確かめる。
    var fileOnly = new ConfigurationBuilder().SetBasePath(builder.Environment.ContentRootPath)
        .AddJsonFile("App_Data/Parameters/General.json", optional: true).Build();
    AutoIssueApiKeyConfigCheck.Validate(general, fileOnly);
    GeneralConfigCheck.ValidateSecretsNotInFile(fileOnly);
    builder.AddBridge(bridge);
}

var app = builder.Build();
// Issuer のサブパスは、ほかのどの処理（静的ファイル・ルーティング・URL の生成）より先に PathBase にする。
if (bridge.Enabled && bridge.PathBase.Length > 0)
{
    app.UseMiddleware<PathBaseMiddleware>(bridge.PathBase, bridge.McpPath);
}

app.UseRequestLocalization();

app.UseExceptionHandler();
app.UseStaticFiles();
app.MapHealthChecks("/health/live");

// 接続を設定するまでは、MCP の操作が成功したように見せない。
if (!bridge.Enabled)
{
    app.MapMethods("/mcp", ["GET", "POST", "DELETE"], (Microsoft.Extensions.Localization.IStringLocalizer<UiText> text) => Results.Problem(
    statusCode: StatusCodes.Status501NotImplemented,
    title: text["NotConfigured"].Value,
        detail: text["ConfigureHelp"].Value));
}
else
{
    await app.InitializeBridgeAsync(bridge);
    if (bridge.UsesTrustedProxy)
    {
        app.UseForwardedHeaders();
    }

    if (!bridge.RequireTls)
    {
        app.Logger.LogWarning("RequireTls が false です。MCP のパス（{McpPath}）は HTTP でも受け付けます。API キーやトークンが平文で流れるため、暗号化された経路でだけ使ってください。", bridge.McpPath);
    }

    var proxyWarned = 0;
    app.Use(async (context, next) =>
    {
        // 転送ヘッダーが処理されずに届く場合、全クライアントが同じ接続元に見えて試行制限を共有してしまう。
        if (context.Request.Headers.ContainsKey("X-Forwarded-For") && Interlocked.Exchange(ref proxyWarned, 1) == 0)
        {
            app.Logger.LogWarning("転送ヘッダーを受信しましたが、信頼できる接続元として処理されていません（直近の接続元は {Peer}）。"
                + "プロキシ配下では TrustedProxyAddresses か TrustedProxyNetworks（段数は ForwardLimit）を設定してください。未設定では全利用者が同じ接続元として扱われ、ログイン試行制限を共有します。",
                context.Connection.RemoteIpAddress);
        }
        // 外部から与えられた Host で OAuth の URL を構成しない。
        var issuer = new Uri(bridge.Issuer);
        // 上位ホストが PathBase/Path を復元した後でも、MCP の 401 に探索先を返す。
        var isMcpPath = CorsSupport.IsMcpPath(context.Request.Path, bridge);
        if (isMcpPath && context.Request.Query.ContainsKey("access_token"))
        {
            context.Response.StatusCode = 400;
            return;
        }
        if (isMcpPath && context.Request.Headers.TryGetValue("Origin", out var origin) && !CorsSupport.IsAllowedOrigin(origin, bridge))
        {
            context.Response.StatusCode = 403;
            return;
        }
        if (context.Request.Path != "/health/live" &&
            (!string.Equals(context.Request.Host.Value, issuer.Authority, StringComparison.OrdinalIgnoreCase)
             || (context.Request.Scheme != issuer.Scheme && !(isMcpPath && TransportSecurity.AllowsMcp(context, bridge)))))
        { context.Response.StatusCode = 400; return; }
        // CORS（#392）。プリフライトは認証・レート制限より前に、ここで応答して終える。
        var corsOrigin = "";
        if (bridge.EnableCors && CorsSupport.IsTarget(context.Request.Path, bridge))
        {
            if (CorsSupport.IsPreflight(context.Request))
            {
                if (!CorsSupport.WritePreflight(context, bridge))
                {
                    app.Logger.LogDebug("許可しない Origin からの CORS のプリフライトを拒否しました（Origin: {Origin}）。",
                        CorsSupport.ForLog(context.Request.Headers.Origin));
                }

                return;
            }

            if (context.Request.Headers.TryGetValue("Origin", out var requestOrigin) && CorsSupport.IsAllowedOrigin(requestOrigin, bridge))
            {
                corsOrigin = requestOrigin.ToString();
            }
        }
        // パスワードは、ラッパーのログイン画面の POST だけで受ける。OAuth のエンドポイントへ送られた場合は、処理せず拒否する（規約 7 の特例 1）。
        if (context.Request.Path.StartsWithSegments("/connect")
            && (context.Request.Query.ContainsKey("password")
                || (context.Request.HasFormContentType && (await context.Request.ReadFormAsync()).ContainsKey("password"))))
        { context.Response.StatusCode = 400; return; }
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.OnStarting(() =>
        {
            if (context.Response.StatusCode == 401 && isMcpPath)
            {
                context.Response.Headers.WWWAuthenticate = bridge.BearerToken.Enabled ? BearerTokenAuthentication.Challenge(bridge)
                    : $"Bearer resource_metadata=\"{BearerTokenAuthentication.MetadataUrl(bridge)}\", scope=\"mcp\"";
            }

            // 例外処理などで応答ヘッダーが消されても付くよう、送信の直前に付ける。
            if (corsOrigin.Length > 0)
            {
                CorsSupport.AddResponseHeaders(context.Response, corsOrigin);
            }

            return Task.CompletedTask;
        });
        await next();
        // ブラウザで /mcp を開いた人には、401 のまま案内の画面を返す（#447）。MCP クライアントの応答は変えない。
        if (isMcpPath && McpBrowserGuide.IsNeeded(context))
        {
            await McpBrowserGuide.WriteAsync(context);
        }
    });
    app.UseRouting();
    app.UseRateLimiter();
    app.UseAuthentication();
    app.UseAuthorization();
    // 外部の IdP のトークンを受ける構成（#431）では、組み込みの OAuth の画面・エンドポイントを公開しない。
    if (!bridge.BearerToken.Enabled)
    {
        app.MapControllers();
    }
    var resourceMetadata = () => Results.Json(new
    {
        resource = bridge.Resource,
        authorization_servers = new[] { bridge.BearerToken.Enabled ? bridge.BearerToken.Authority : bridge.Issuer },
        scopes_supported = bridge.BearerToken.Enabled ? bridge.BearerToken.PublishedScopes : ["mcp"],
        bearer_methods_supported = new[] { "header" }
    });
    app.MapGet("/.well-known/oauth-protected-resource", resourceMetadata);
    // RFC 9728 のパス挿入形式（リソースのパスを付けた形）。公開の MCP のパスに連動し、同じメタデータをそのまま返す。
    if (bridge.McpPath != "/")
    {
        app.MapGet("/.well-known/oauth-protected-resource" + bridge.McpPath, resourceMetadata);
    }
    app.MapMethods(bridge.McpPath, ["GET", "POST", "DELETE"], async (HttpContext context, McpProxy proxy) =>
    {
        await proxy.ForwardAsync(context);
    }).RequireAuthorization(new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
    {
        // 外部 IdP のトークン（#431）と API キーでの直接接続（#428）は併用できない（起動時に拒否する）。
        AuthenticationSchemes = bridge.BearerToken.Enabled ? BearerTokenAuthentication.SchemeName
            : bridge.DirectApiKey.Enabled ? DirectApiKeyAuthenticationHandler.SchemeName
            : OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme
    });
}

app.Run();

// WebApplicationFactory から起動して HTTP 経由で検証するために公開する。
public partial class Program;
