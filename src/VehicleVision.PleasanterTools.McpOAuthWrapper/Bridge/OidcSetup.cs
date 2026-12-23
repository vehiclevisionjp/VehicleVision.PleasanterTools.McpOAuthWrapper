using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// IdP の結果をラッパーの同意へ引き渡す短命の票。数値の ID と使い捨ての値だけで、クレーム・メール・トークンは含めない。
public sealed record IdpIdentityTicket(int TenantId, int UserId, string Nonce, string Route, string Provider = "", string Binding = "");

public sealed class IdpTicketProtector(IDataProtectionProvider protection)
{
    private ITimeLimitedDataProtector Protector => protection.CreateProtector("Idp.Identity.v1").ToTimeLimitedDataProtector();

    public string Protect(IdpIdentityTicket ticket) => Protector.Protect(JsonSerializer.Serialize(ticket), TimeSpan.FromMinutes(2));

    public IdpIdentityTicket? Unprotect(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 4096)
        {
            return null;
        }

        try { return JsonSerializer.Deserialize<IdpIdentityTicket>(Protector.Unprotect(value)); }
        catch (Exception ex) when (ex is CryptographicException or JsonException or ArgumentException) { return null; }
    }
}

// OIDC（認可コード + PKCE）の IdP 連携の組み込み。ASP.NET Core 標準の OpenIdConnect ハンドラー（Microsoft、MIT）が、
// 探索・署名鍵の取得と更新・state・nonce・PKCE・署名／発行者／宛先（aud）／期限の検証を行う。
// ラッパー固有の処理（Users への対応付け・状態確認・同意への引き継ぎ）は、検証が済んだあとのイベントだけに置く。
public static partial class OidcSetup
{
    public const string RequestTicketItem = "req";
    public const string CultureItem = "culture";
    public const string ProviderItem = "idp";
    public const string CompletePath = "/account/oidc/complete";
    public const string TicketIdPrefix = "idp:";

    [GeneratedRegex(@"IDX\d{4,6}", RegexOptions.CultureInvariant)]
    private static partial Regex IdxCode();

    [GeneratedRegex(@"error: '([a-z_]{1,40})'", RegexOptions.CultureInvariant)]
    private static partial Regex ProtocolError();

    // Users を 1 行に決める共通の層（OIDC と Windows ログインが使う）。読み取りだけで、利用者は作らない。
    public static void AddIdpUserResolution(this WebApplicationBuilder builder, BridgeOptions options)
    {
        builder.Services.AddScoped<IPleasanterIdentityStore, PleasanterIdentityStore>();
        builder.Services.AddScoped(provider => new IdpUserResolver(options, provider.GetRequiredService<IPleasanterIdentityStore>(),
            provider.GetRequiredService<IPleasanterUserStore>()));
    }

    public static void AddOidcLogin(this WebApplicationBuilder builder, BridgeOptions options, bool allowHttp)
    {
        builder.Services.AddSingleton<IdpTicketProtector>();
        foreach (var provider in options.IdpProviders().Where(p => p.IsOidc))
        {
            AddOidcProvider(builder, options, provider, allowHttp);
        }
    }

    private static void AddOidcProvider(WebApplicationBuilder builder, BridgeOptions options, IdpProvider provider, bool allowHttp)
    {
        var oidc = provider.Oidc!;
        // 名前の接頭辞: __Host- は Path=/ が必須だが、ハンドラーは Path をコールバックのパス（PathBase を含む）にするため、__Secure- を使う。
        // 追加の IdP は Id を名前に含め、別の IdP の Cookie を流用できないようにする。
        var cookiePrefix = (allowHttp ? "McpBridge.Oidc" : "__Secure-McpBridge.Oidc") + provider.OidcCookieSuffix;
        builder.Services.AddAuthentication().AddOpenIdConnect(provider.Scheme, o =>
        {
            o.Authority = oidc.NormalizedAuthority;
            o.ClientId = oidc.ClientId;
            o.ClientSecret = oidc.ClientSecret.Length == 0 ? null : oidc.ClientSecret;
            o.ResponseType = OpenIdConnectResponseType.Code;
            // クエリで受ける（form_post の SameSite=None の Cookie を避け、Lax にできる）。
            o.ResponseMode = OpenIdConnectResponseMode.Query;
            o.UsePkce = true;
            // IdP が PAR（RFC 9126）を公表していても使わない（既定の「あれば使う」は、IdP のクライアント設定によって失敗が分かれる）。
            // 認可要求は PKCE（S256）・state・nonce 付きの通常の形で送る。
            o.PushedAuthorizationBehavior = PushedAuthorizationBehavior.Disable;
            o.Scope.Clear();
            foreach (var scope in oidc.RequestedScopes)
            {
                o.Scope.Add(scope);
            }

            o.CallbackPath = provider.OidcCallbackPath;
            o.SignedOutCallbackPath = provider.OidcSignedOutPath;
            o.RemoteSignOutPath = provider.OidcRemoteSignOutPath;
            o.SaveTokens = false;
            o.GetClaimsFromUserInfoEndpoint = false;
            // クレーム名を変換しない（sub が NameIdentifier などに化けると、対応付けの鍵がずれる）。
            o.MapInboundClaims = false;
            o.RequireHttpsMetadata = !allowHttp;
            o.DisableTelemetry = true;
            o.BackchannelTimeout = TimeSpan.FromSeconds(oidc.TimeoutSeconds);
            // メタデータ・鍵・トークンの取得は、リダイレクトに従わない（IdP の応答で別の接続先へ誘導されない）。
            var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(oidc.TimeoutSeconds) };
            if (oidc.CaCertificatePath.Length > 0)
            {
                var roots = new System.Security.Cryptography.X509Certificates.X509Certificate2Collection();
                roots.ImportFromPemFile(oidc.CaCertificatePath);
                handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, chain, errors) => LdapCertificateValidation.Validate(certificate, chain, errors, roots);
            }

            o.BackchannelHttpHandler = handler;
            o.AutomaticRefreshInterval = TimeSpan.FromMinutes(oidc.AutomaticRefreshMinutes);
            o.RefreshInterval = TimeSpan.FromMinutes(oidc.MinimumRefreshMinutes);
            o.RefreshOnIssuerKeyNotFound = true;
            o.UseTokenLifetime = false;
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                RequireSignedTokens = true,
                RequireExpirationTime = true,
                ValidateLifetime = true,
                ValidateAudience = true,
                ValidAudience = oidc.ClientId,
                ValidateIssuer = true,
                ClockSkew = TimeSpan.FromSeconds(oidc.ClockSkewSeconds),
                // 共有シークレットの HMAC と none は受け付けない（鍵は IdP の JWKS の公開鍵だけ）。
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
                    SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
                    SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.EcdsaSha512]
            };
            foreach (var (cookie, suffix) in new[] { (o.CorrelationCookie, ".Corr"), (o.NonceCookie, ".Nonce") })
            {
                cookie.Name = cookiePrefix + suffix;
                cookie.SameSite = SameSiteMode.Lax;
                cookie.HttpOnly = true;
                cookie.SecurePolicy = allowHttp ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
            }

            o.Events = new OpenIdConnectEvents
            {
                OnRedirectToIdentityProvider = context =>
                {
                    // 外部から与えられた Host で戻り先を作らず、設定した Issuer（PathBase を含む公開 URL）から組み立てる。
                    // IdP に登録する URL と一致させる（導入手順に示す）。
                    context.ProtocolMessage.RedirectUri = provider.OidcCallbackUri(options);
                    if (oidc.ForceReauthentication)
                    {
                        context.ProtocolMessage.Prompt = "login";
                    }

                    if (oidc.RequireRecentAuthentication)
                    {
                        // max_age=0 は prompt=login と同じ意味（OpenID Connect Core 1.0 の 3.1.2.1）で、max_age を付けると ID トークンに auth_time が必須になる。
                        // 0 以外にすると、IdP が要求の発行より前の認証を再利用でき、下の検証（要求の発行時刻より後）と矛盾して正当な応答まで拒否するため、0 にする。
                        context.ProtocolMessage.MaxAge = "0";
                        context.Properties.Items[OidcAuthTimeRules.IssuedItem] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
                    }

                    return Task.CompletedTask;
                },
                OnTokenValidated = context =>
                {
                    // aud が複数のとき、認可された当事者（azp）が自分であることを要求する（OIDC Core 3.1.3.7）。
                    var audiences = context.Principal?.FindAll("aud").Select(c => c.Value).Distinct(StringComparer.Ordinal).Count() ?? 0;
                    if (audiences > 1 && context.Principal?.FindFirst("azp")?.Value != oidc.ClientId)
                    {
                        context.Fail("azp mismatch");
                    }

                    return Task.CompletedTask;
                },
                // IdP が署名鍵を入れ替えた直後は、IdP の応答の鍵 ID がまだ手元の鍵一覧にない。検証の前に 1 回だけ取り直して待ち、
                // 最初のログインから通す（取り直しは MinimumRefreshMinutes に 1 回までで、IdP の応答に含まれる鍵 ID だけが契機になる）。
                OnTokenResponseReceived = context => EnsureSigningKeyAsync(context, context.HttpContext.RequestAborted),
                OnTicketReceived = context => TicketReceivedAsync(context, provider),
                OnRemoteFailure = context =>
                {
                    context.HandleResponse();
                    LoggerFor(context.HttpContext).LogInformation("OIDC のログインに失敗しました（IdP {Idp}、ID {ProviderId}、分類 {Reason}）。",
                        oidc.NormalizedAuthority, provider.Id, Classify(context.Failure));
                    return CompleteAsync(context.HttpContext, context.Properties, null);
                },
                OnAccessDenied = context =>
                {
                    context.HandleResponse();
                    LoggerFor(context.HttpContext).LogInformation("OIDC のログインが IdP で完了しませんでした（IdP {Idp}、ID {ProviderId}、分類 access_denied）。", oidc.NormalizedAuthority, provider.Id);
                    return CompleteAsync(context.HttpContext, context.Properties, null);
                },
                // IdP 起点のログアウト通知は使わない（ラッパーは IdP のセッションを持たない）。
                OnRemoteSignOut = context =>
                {
                    context.HandleResponse();
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    return Task.CompletedTask;
                }
            };
        });
    }

    private static async Task EnsureSigningKeyAsync(TokenResponseReceivedContext context, CancellationToken cancellationToken)
    {
        var manager = context.Options.ConfigurationManager;
        string? kid;
        try
        {
            kid = string.IsNullOrEmpty(context.TokenEndpointResponse.IdToken) ? null : new JsonWebToken(context.TokenEndpointResponse.IdToken).Kid;
        }
        catch (ArgumentException)
        {
            return;
        }

        if (manager is null || string.IsNullOrEmpty(kid))
        {
            return;
        }

        static bool Has(OpenIdConnectConfiguration configuration, string kid)
            => configuration.SigningKeys.Any(k => k.KeyId == kid) || configuration.JsonWebKeySet?.Keys.Any(k => k.Kid == kid) == true;
        if (Has(await manager.GetConfigurationAsync(cancellationToken), kid))
        {
            return;
        }

        manager.RequestRefresh();
        for (var i = 0; i < 10; i++)
        {
            await Task.Delay(300, cancellationToken);
            if (Has(await manager.GetConfigurationAsync(cancellationToken), kid))
            {
                return;
            }
        }
    }

    // IdP に登録するリダイレクト URI（Issuer + account/oidc/callback。サブパスでも PathBase を含む）。
    public static string CallbackUri(BridgeOptions options) => new Uri(new Uri(options.Issuer), OidcLoginOptions.CallbackPath.TrimStart('/')).AbsoluteUri;

    private static ILogger LoggerFor(HttpContext context) => context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Oidc");

    // 例外の種類と IDX の番号、プロトコルの error コードだけを残す。メッセージ全体はトークンの一部を含み得るため出さない。
    private static string Classify(Exception? failure)
    {
        if (failure is null)
        {
            return "unknown";
        }

        var text = failure.Message + " " + failure.InnerException?.Message;
        var idx = IdxCode().Match(text);
        var error = ProtocolError().Match(text);
        return failure.GetType().Name + (idx.Success ? " " + idx.Value : "") + (error.Success ? " error=" + error.Groups[1].Value : "");
    }

    // 配列のクレームは値ごとの複数のクレームとして、文字列のクレームは 1 つのクレームとして届く。どちらも同じ一覧で扱う。
    private static IReadOnlyList<string> ClaimValues(System.Security.Claims.ClaimsPrincipal principal, string claim, bool verifiedOnly)
    {
        if (verifiedOnly && claim == "email" && !string.Equals(principal.FindFirst("email_verified")?.Value, "true", StringComparison.OrdinalIgnoreCase))
        {
            return [];
        }

        return principal.FindAll(claim).Select(c => c.Value).Where(v => v.Length > 0).ToList();
    }

    private static async Task TicketReceivedAsync(TicketReceivedContext context, IdpProvider provider)
    {
        context.HandleResponse();
        var oidc = provider.Oidc!;
        var services = context.HttpContext.RequestServices;
        var logger = LoggerFor(context.HttpContext);
        var principal = context.Principal;
        // 開始した IdP と応答を受けた IdP が同じことを確かめる（取り違えの防止。state の保護の目的もスキームごとに分かれる）。
        var started = context.Properties?.Items.TryGetValue(ProviderItem, out var item) == true ? item : null;
        if (principal is null || (started ?? IdpProvider.LegacyOidcId) != provider.Id || (started is null && !provider.IsLegacy))
        {
            await CompleteAsync(context.HttpContext, context.Properties, null);
            return;
        }

        // 認証の新しさ（#345）。署名検証済みの ID トークンの auth_time だけを使い（UserInfo は取得しない）、属性の許可拒否・Users への対応付け・票の発行より前に評価する。
        if (oidc.RequireRecentAuthentication)
        {
            var authTimes = principal.FindAll("auth_time").Select(c => c.Value).ToList();
            var issued = context.Properties?.Items.TryGetValue(OidcAuthTimeRules.IssuedItem, out var issuedValue) == true ? issuedValue : null;
            if (OidcAuthTimeRules.Check(authTimes, issued, TimeSpan.FromSeconds(oidc.ClockSkewSeconds), DateTimeOffset.UtcNow) is { } authTimeReason)
            {
                logger.LogInformation("OIDC のログインを拒否しました（IdP {Idp}、ID {ProviderId}、分類 {Reason}）。", oidc.NormalizedAuthority, provider.Id, authTimeReason);
                await CompleteAsync(context.HttpContext, context.Properties, null);
                return;
            }
        }

        // IdP の属性による許可・拒否（#242）。署名検証済みの ID トークンのクレームだけを使い、Users への対応付けより前に評価する
        // （拒否された人の Users を読まず、対応付けの成否で拒否の理由が変わらないため）。理由の分類は固定で、クレームの名前・値は残さない。
        // メールは、許可の規則には email_verified が true のときだけ値として使う（未確認のメールで許可を得させない）。
        // 拒否の規則には未確認の値も使う（メールが未確認であることで、拒否の規則をすり抜けさせない）。
        var verdict = oidc.AttributeAccess.Evaluate(claim => ClaimValues(principal, claim, verifiedOnly: false), claim => ClaimValues(principal, claim, verifiedOnly: true), "email");
        if (IdpAttributeAccessOptions.Reason(verdict) is { } attributeReason)
        {
            logger.LogInformation("OIDC のログインを拒否しました（IdP {Idp}、ID {ProviderId}、分類 {Reason}）。", oidc.NormalizedAuthority, provider.Id, attributeReason);
            await CompleteAsync(context.HttpContext, context.Properties, null);
            return;
        }

        var values = principal.FindAll(oidc.MatchClaim).Select(c => c.Value).ToList();
        if (oidc.RequireEmailVerified && oidc.MatchClaim == "email"
            && !string.Equals(principal.FindFirst("email_verified")?.Value, "true", StringComparison.OrdinalIgnoreCase))
        {
            logger.LogInformation("OIDC のログインを拒否しました（IdP {Idp}、ID {ProviderId}、分類 メールが未確認）。", oidc.NormalizedAuthority, provider.Id);
            await CompleteAsync(context.HttpContext, context.Properties, null);
            return;
        }

        var result = await services.GetRequiredService<IdpUserResolver>().ResolveAsync(values, oidc.Match, oidc.UserMappings, context.HttpContext.RequestAborted);
        if (result.Status != IdpResolveStatus.Success)
        {
            logger.LogInformation("OIDC のログインを拒否しました（IdP {Idp}、ID {ProviderId}、分類 {Reason}）。", oidc.NormalizedAuthority, provider.Id, result.Reason);
            await CompleteAsync(context.HttpContext, context.Properties, null);
            return;
        }

        var user = result.User!;
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await services.GetRequiredService<IBridgeState>().CreateConsentAsync(IdpProvider.TicketMark(provider.Id, nonce), context.HttpContext.RequestAborted);
        var binding = IdpBinding.Issue(context.HttpContext, nonce, CompletePath, SameSiteMode.Lax);
        var ticket = services.GetRequiredService<IdpTicketProtector>().Protect(new IdpIdentityTicket(user.TenantId, user.UserId, nonce, "OIDC", provider.Id, binding));
        logger.LogInformation("OIDC のログインを確認しました（IdP {Idp}、ID {ProviderId}、UserId {UserId}）。", oidc.NormalizedAuthority, provider.Id, user.UserId);
        await CompleteAsync(context.HttpContext, context.Properties, ticket);
    }

    // 結果（票。失敗なら null）とともに、ラッパーの完了のパスへ戻す。要求の票と言語は、開始時に状態へ入れたものを使う。
    private static async Task CompleteAsync(HttpContext context, AuthenticationProperties? properties, string? ticket)
    {
        var query = new Dictionary<string, string?>();
        if (properties?.Items.TryGetValue(RequestTicketItem, out var request) == true && request is not null)
        {
            query["requestTicket"] = request;
        }

        if (properties?.Items.TryGetValue(CultureItem, out var culture) == true && culture is not null)
        {
            query["culture"] = culture;
        }

        if (ticket is not null)
        {
            query["ticket"] = ticket;
        }

        if (!query.ContainsKey("requestTicket"))
        {
            // 状態を復元できない（state の不一致・期限切れ）。戻り先がないので、案内だけ返す。
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            context.Response.ContentType = "text/plain; charset=utf-8";
            await context.Response.WriteAsync("Sign-in could not be confirmed. Start the connection again from the app.");
            return;
        }

        context.Response.Redirect(QueryHelpers.AddQueryString(context.Request.PathBase + CompletePath, query));
    }
}
