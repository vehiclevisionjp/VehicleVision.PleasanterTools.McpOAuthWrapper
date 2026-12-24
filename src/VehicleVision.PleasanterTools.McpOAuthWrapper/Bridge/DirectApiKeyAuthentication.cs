using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using VehicleVision.PleasanterTools.Core.Security;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// OAuth を使わない API キーでの直接接続（#428）。DirectApiKey:Enabled が true のときだけ登録し、MCP のパスの認証に使う。
/// 受け方は姉妹製品の McpServer と同じで、X-API-Key、なければ Authorization: Bearer。Bearer が OAuth のアクセストークンなら、
/// 従来どおり OpenIddict の検証に任せる。ここでは本人の特定と試行制限だけを行い、利用者の状態・許可／拒否リスト・
/// 流量制限などの確認は、OAuth と同じ <see cref="McpProxy"/> が行う。
/// API キーは、この要求の中だけで扱い、保存・キャッシュ・ログ出力しない（規約 7）。
/// </summary>
public sealed partial class DirectApiKeyAuthenticationHandler(IOptionsMonitor<AuthenticationSchemeOptions> schemeOptions,
    ILoggerFactory loggers, UrlEncoder encoder, BridgeOptions options, IPleasanterUserStore users, AttemptGuard guard,
    IOpenIddictTokenManager tokens)
    : AuthenticationHandler<AuthenticationSchemeOptions>(schemeOptions, loggers, encoder)
{
    public const string SchemeName = "McpOAuthOrApiKey";
    public const string HeaderName = "X-API-Key";
    // OAuth のクライアント ID と同じ値にならないようにする（MCP セッションの結び付けに使う）。
    public const string Presenter = "mcp-bridge:direct-api-key";
    public const int MaxKeyLength = 1024;
    private const int RetryAfterSeconds = 900;
    private static readonly object Limited = new();
    private static readonly object KeyRejected = new();

    // 署名付き JWT の形（3 区切り）の Bearer は、OAuth のトークンとしてだけ扱う（McpServer と同じ切り分け）。
    [GeneratedRegex(@"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex JwtShape();

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers[HeaderName];
        if (!string.IsNullOrWhiteSpace(header.ToString()))
        {
            return await AuthenticateKeyAsync(header.ToString());
        }

        const string prefix = "Bearer ";
        var authorization = Request.Headers[HeaderNames.Authorization].ToString();
        var bearer = authorization.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? authorization[prefix.Length..].Trim() : "";
        var oauth = await Context.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (oauth.Succeeded || bearer.Length == 0 || bearer.Length > MaxKeyLength || JwtShape().IsMatch(bearer))
        {
            return oauth;
        }

        // 期限切れ・失効した不透明トークンは、API キーの失敗として数えない（状態に残っている間）。
        if (await tokens.FindByReferenceIdAsync(bearer, Context.RequestAborted) is not null)
        {
            return oauth;
        }

        return await AuthenticateKeyAsync(bearer);
    }

    private async Task<AuthenticateResult> AuthenticateKeyAsync(string apiKey)
    {
        var cancellationToken = Context.RequestAborted;
        var ip = Context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var attempt = "mcp-apikey-ip:" + ip;
        // 先に 1 回分を確保し、成功したら戻す（並行した総当たりで上限を超えないようにする）。
        var lease = await guard.TryAcquireAsync([new(attempt, options.DirectApiKey.MaxFailedAttemptsPerIp)], cancellationToken);
        if (lease is null)
        {
            Context.Items[Limited] = true;
            Logger.LogWarning("API キーでの直接接続の試行回数が上限に達しました（接続元 {Ip}）。", ip);
            return AuthenticateResult.Fail("rate_limited");
        }

        PleasanterUser? user;
        try
        {
            user = apiKey.Length > MaxKeyLength ? null
                : await users.FindByApiKeyAsync(options.TenantId, apiKey, cancellationToken);
        }
        catch
        {
            // 資格情報の誤りではない（DB の障害や切断）ので、数えない。
            await lease.ReleaseAsync(CancellationToken.None);
            throw;
        }

        if (user is null || user.TenantId != options.TenantId || !user.VerifyApiKey(apiKey) || !user.CanUseApi(options.DatabaseNow))
        {
            Context.Items[KeyRejected] = true;
            Logger.LogInformation("API キーでの直接接続の認証に失敗しました（接続元 {Ip}）。", ip);
            return AuthenticateResult.Fail("invalid_api_key");
        }

        await lease.ReleaseAsync(CancellationToken.None);
        // 監査: 誰が・いつ（ログの時刻）・どの方式で。API キーは残さない。
        Logger.LogInformation(new EventId(2230, "DirectApiKeyAudit"),
            "API キーでの直接接続を認証しました（方式 direct-api-key、UserId {UserId}、接続元 {Ip}）。", user.UserId, ip);
        var identity = new ClaimsIdentity(SchemeName);
        identity.AddClaim(new Claim("tenant_id", user.TenantId.ToString()));
        identity.AddClaim(new Claim("user_id", user.UserId.ToString()));
        identity.AddClaim(new Claim("key_owner_id", user.UserId.ToString()));
        identity.AddClaim(new Claim("api_key_stamp", McpProxy.Stamp(user.ApiKey)));
        identity.AddClaim(new Claim("key_owner_stamp", McpProxy.Stamp(user.ApiKey)));
        var principal = new ClaimsPrincipal(identity);
        principal.SetScopes("mcp");
        principal.SetPresenters(Presenter);
        return AuthenticateResult.Success(new AuthenticationTicket(principal, SchemeName));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (Context.Items.ContainsKey(Limited))
        {
            Response.StatusCode = StatusCodes.Status429TooManyRequests;
            Response.Headers.RetryAfter = RetryAfterSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return Task.CompletedTask;
        }

        // API キーの経路では OpenIddict の検証が走っていないため、そのチャレンジに任せると 403 になる。
        if (Context.Items.ContainsKey(KeyRejected))
        {
            Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        }

        return Context.ChallengeAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme, properties);
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
}
