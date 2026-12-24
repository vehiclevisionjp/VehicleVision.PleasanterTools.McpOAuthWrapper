using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 外部の IdP のアクセストークンの受け付け（#431）。署名・発行者・audience・期限の検証は JwtBearer に任せ、
/// ここでは必須スコープ・属性の許可拒否・Users への対応付けを毎回確かめて、組み込みの OAuth と同じ形の本人に置き換える。
/// 利用者の状態・許可／拒否リスト・流量制限・ツールセットは、同じ <see cref="McpProxy"/> が確かめる。
/// トークンは保存・ログ出力せず、上流の Pleasanter へも渡さない（中継は本人の Users.ApiKey だけ）。
/// </summary>
public static class BearerTokenAuthentication
{
    public const string SchemeName = "McpExternalBearer";
    // MCP セッションの結び付けに使う、呼び出し元の名前の接頭辞。
    public const string PresenterPrefix = "mcp-bridge:bearer-token:";
    private const string InsufficientScopeItem = "mcp-bearer-insufficient-scope";
    private static readonly EventId AuditEvent = new(2231, "BearerTokenAudit");

    public static void AddExternalBearer(this WebApplicationBuilder builder, BridgeOptions options, bool allowHttp)
    {
        var bearer = options.BearerToken;
        builder.AddIdpUserResolution(options);
        builder.Services.AddAuthentication().AddJwtBearer(SchemeName, o =>
        {
            o.Authority = bearer.Authority.TrimEnd('/');
            o.RequireHttpsMetadata = !allowHttp;
            // クレーム名を変換しない（ClaimName の指定のとおりに読む）。
            o.MapInboundClaims = false;
            // 失敗の詳細（トークンの内容を含み得る）を応答に出さない。
            o.IncludeErrorDetails = false;
            o.SaveToken = false;
            o.BackchannelTimeout = TimeSpan.FromSeconds(bearer.TimeoutSeconds);
            o.AutomaticRefreshInterval = TimeSpan.FromMinutes(bearer.AutomaticRefreshMinutes);
            o.RefreshInterval = TimeSpan.FromMinutes(bearer.MinimumRefreshMinutes);
            o.RefreshOnIssuerKeyNotFound = true;
            // メタデータ・鍵の取得は、リダイレクトに従わない。
            var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(bearer.TimeoutSeconds) };
            if (bearer.CaCertificatePath.Length > 0)
            {
                var roots = new System.Security.Cryptography.X509Certificates.X509Certificate2Collection();
                roots.ImportFromPemFile(bearer.CaCertificatePath);
                handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, chain, errors) => LdapCertificateValidation.Validate(certificate, chain, errors, roots);
            }

            o.BackchannelHttpHandler = handler;
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                RequireSignedTokens = true,
                RequireExpirationTime = true,
                ValidateLifetime = true,
                ValidateAudience = true,
                ValidAudience = bearer.Audience,
                ValidateIssuer = true,
                ClockSkew = TimeSpan.FromSeconds(bearer.ClockSkewSeconds),
                // 共有シークレットの HMAC と none は受け付けない。
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
                    SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
                    SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.EcdsaSha512]
            };
            o.Events = new JwtBearerEvents
            {
                OnTokenValidated = context => ResolveAsync(context, options),
                OnAuthenticationFailed = context =>
                {
                    // 例外の型だけを残す（メッセージはトークンの一部を含み得る）。
                    Logger(context.HttpContext).LogInformation("アクセストークンの検証に失敗しました（分類 {Type}）。", context.Exception.GetType().Name);
                    return Task.CompletedTask;
                },
                OnChallenge = context =>
                {
                    if (context.HttpContext.Items.ContainsKey(InsufficientScopeItem))
                    {
                        context.HandleResponse();
                        context.Response.StatusCode = StatusCodes.Status403Forbidden;
                        context.Response.Headers.WWWAuthenticate = InsufficientScopeChallenge(options);
                    }

                    return Task.CompletedTask;
                }
            };
        });
    }

    // 保護リソースのメタデータ（RFC 9728）の場所。
    public static string MetadataUrl(BridgeOptions options) => new Uri(new Uri(options.Issuer), ".well-known/oauth-protected-resource").AbsoluteUri;

    public static string Challenge(BridgeOptions options)
    {
        var scopes = options.BearerToken.PublishedScopes;
        return $"Bearer resource_metadata=\"{MetadataUrl(options)}\""
            + (scopes.Count > 0 ? $", scope=\"{string.Join(' ', scopes)}\"" : "");
    }

    private static string InsufficientScopeChallenge(BridgeOptions options)
        => $"Bearer error=\"insufficient_scope\", resource_metadata=\"{MetadataUrl(options)}\", scope=\"{string.Join(' ', options.BearerToken.RequiredScopes)}\"";

    private static ILogger Logger(HttpContext context)
        => context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("BearerToken");

    private static async Task ResolveAsync(TokenValidatedContext context, BridgeOptions options)
    {
        var bearer = options.BearerToken;
        var principal = context.Principal!;
        var logger = Logger(context.HttpContext);
        void Reject(string reason)
        {
            logger.LogInformation("アクセストークンでの接続を拒否しました（分類 {Reason}）。", reason);
            context.Fail("rejected");
        }

        // roles は委任スコープとして扱わない。
        var scopes = principal.Claims.Where(c => c.Type is "scope" or "scp")
            .SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToHashSet(StringComparer.Ordinal);
        if (!bearer.RequiredScopes.All(scopes.Contains))
        {
            context.HttpContext.Items[InsufficientScopeItem] = true;
            Reject("必須のスコープがない");
            return;
        }

        IReadOnlyList<string> Values(string claim, bool verifiedOnly) =>
            verifiedOnly && claim == "email" && !EmailVerified(principal)
                ? [] : principal.FindAll(claim).Select(c => c.Value).Where(v => v.Length > 0).ToList();

        var verdict = bearer.AttributeAccess.Evaluate(claim => Values(claim, false), claim => Values(claim, true), "email");
        if (IdpAttributeAccessOptions.Reason(verdict) is { } attributeReason)
        {
            Reject(attributeReason);
            return;
        }

        if (bearer.RequireEmailVerified && bearer.ClaimName == "email" && !EmailVerified(principal))
        {
            Reject("メールが未確認");
            return;
        }

        var result = await context.HttpContext.RequestServices.GetRequiredService<IdpUserResolver>()
            .ResolveAsync(Values(bearer.ClaimName, false), bearer.Match, context.HttpContext.RequestAborted);
        if (result.Status != IdpResolveStatus.Success)
        {
            Reject(result.Reason);
            return;
        }

        var user = result.User!;
        var identity = new ClaimsIdentity(SchemeName);
        identity.AddClaim(new Claim("tenant_id", user.TenantId.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        identity.AddClaim(new Claim("user_id", user.UserId.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        identity.AddClaim(new Claim("key_owner_id", user.UserId.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        identity.AddClaim(new Claim("api_key_stamp", McpProxy.Stamp(user.ApiKey)));
        identity.AddClaim(new Claim("key_owner_stamp", McpProxy.Stamp(user.ApiKey)));
        var replaced = new ClaimsPrincipal(identity);
        // スコープの確認は上で済んでいる。McpProxy は組み込みの OAuth と同じ mcp スコープを見る。
        replaced.SetScopes("mcp");
        replaced.SetPresenters(PresenterPrefix + (principal.FindFirstValue("azp") ?? principal.FindFirstValue("appid")
            ?? principal.FindFirstValue("client_id") ?? ""));
        context.Principal = replaced;
        // 監査: 誰が・いつ（ログの時刻）・どの方式で。トークンは残さない。
        logger.LogInformation(AuditEvent, "外部 IdP のアクセストークンでの接続を認証しました（方式 bearer-token、UserId {UserId}、接続元 {Ip}）。",
            user.UserId, context.HttpContext.Connection.RemoteIpAddress);
    }

    private static bool EmailVerified(ClaimsPrincipal principal)
        => string.Equals(principal.FindFirstValue("email_verified"), "true", StringComparison.OrdinalIgnoreCase);
}
