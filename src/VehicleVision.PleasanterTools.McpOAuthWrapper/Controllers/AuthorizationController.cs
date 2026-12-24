using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AttemptGuard = VehicleVision.PleasanterTools.Core.Security.AttemptGuard;
using AttemptRule = VehicleVision.PleasanterTools.Core.Security.AttemptRule;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.SessionLink;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

public sealed record ConsentView(string ClientName, string RedirectUri, string ActionUrl,
    string PleasanterUrl, string RequestTicket, string? Error = null,
    string? Ticket = null, string? LoginId = null, string? KeyDescription = null,
    bool ShowApiKey = true, string? PleasanterLoginUrl = null, bool ShowPassword = false, string? PasswordActionUrl = null,
    string? CreateKeyTicket = null, string? CreateKeyActionUrl = null,
    string? WindowsActionUrl = null, string? WindowsLabel = null,
    string? PasskeyStartUrl = null, string? PasskeyOptions = null, string? PasskeyTicket = null, string? PasskeyActionUrl = null,
    IReadOnlyList<IdpButton>? IdpButtons = null);

// 認可画面に並べる IdP のボタン 1 件。Url は開始の受け口（GET）、Label は設定した表示名（旧来の単一の設定で空なら既定の文言）。
public sealed record IdpButton(string Id, string Protocol, string Url, string Label, bool IsLegacy);

[EnableRateLimiting("oauth")]
[RequestSizeLimit(16384)]
public sealed partial class AuthorizationController(BridgeOptions options, IPleasanterUserStore users,
    IOpenIddictApplicationManager applications, AttemptGuard guard, IBridgeState state, IDataProtectionProvider protection,
    Microsoft.Extensions.Localization.IStringLocalizer<UiText> text, PleasanterSsoClient sso, IPleasanterApiKeyCreator creator,
    ILogger<AuthorizationController> logger, IAccessGate access, ContractIpRestriction contractIp,
    PasswordLoginService? passwordLogin = null, TotpVerifier? totp = null,
    VehicleVision.PleasanterTools.Core.Passkey.PleasanterPasskeyVerifier? passkey = null)
    : Controller
{
    private ITimeLimitedDataProtector Protector<T>() => protection.CreateProtector("OAuth.Consent.v2", typeof(T).Name).ToTimeLimitedDataProtector();
    // __Host- の Cookie は Path=/ が必須。サブパスでは、サブパスに限定できる __Secure- を使う。
    private string ApprovalCookie => !Request.IsHttps ? "McpBridge.Approval"
        : Request.PathBase.HasValue ? "__Secure-McpBridge.Approval" : "__Host-McpBridge.Approval";

    [HttpGet("/connect/authorize")]
    public async Task<IActionResult> Authorize(CancellationToken cancellationToken)
    {
        var request = HttpContext.GetOpenIddictServerRequest()!;
        if (!ValidRequest(request))
        {
            return Reject(Errors.InvalidRequest);
        }

        if (Request.Cookies.TryGetValue(ApprovalCookie, out var approval))
        {
            Response.Cookies.Delete(ApprovalCookie, CookieOptions());
            var identity = Unprotect<ApprovedIdentity>(approval);
            if (identity is null || identity.RequestHash != Hash(Request.QueryString.Value ?? "") || identity.TenantId != options.TenantId)
            {
                return Reject(Errors.AccessDenied);
            }

            var consumed = await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
            if (!consumed)
            {
                return Reject(Errors.AccessDenied);
            }

            if (!TotpSatisfied(identity.LoginMode, identity.TotpVerified, identity.TotpWaived))
            {
                return Reject(Errors.AccessDenied);
            }

            var user = await users.FindByIdAsync(identity.TenantId, identity.UserId, cancellationToken);
            if (user is null || !user.CanUseApi(options.DatabaseNow) || McpProxy.Stamp(user.ApiKey) != identity.ApiKeyStamp
                || !HasKey(user, identity.KeyOwnerId, identity.KeyOwnerStamp))
            {
                return Reject(Errors.AccessDenied);
            }

            // 同意のあとに許可・拒否リストが変わった場合に、コードを発行しない。
            if (!await AccessAllowedAsync(user, "authorize", cancellationToken))
            {
                return Reject(Errors.AccessDenied);
            }

            var authorizeIp = await contractIp.CheckAsync(user.UserId, HttpContext.Connection.RemoteIpAddress, "authorize", cancellationToken);
            if (authorizeIp != ContractIpVerdict.Allowed)
            {
                return authorizeIp == ContractIpVerdict.Denied ? Reject(Errors.AccessDenied) : StatusCode(StatusCodes.Status503ServiceUnavailable);
            }

            var claims = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            if (identity.LoginMode is BridgeOptions.OidcMode or BridgeOptions.SamlMode)
            {
                // 監査: どの IdP（Id）で本人確認したか。クレームの値は残さない。トークンへは入れない（発行済みのトークンとの互換）。
                logger.LogInformation("IdP 連携で認可コードを発行します（モード {Mode}、ID {ProviderId}、UserId {UserId}）。",
                    identity.LoginMode, ProviderIdOf(identity.Provider, identity.LoginMode), user.UserId);
            }
            claims.AddClaim(new Claim(Claims.Subject, $"{user.TenantId}:{user.UserId}"));
            claims.AddClaim(new Claim("tenant_id", user.TenantId.ToString()).SetDestinations(Destinations.AccessToken));
            claims.AddClaim(new Claim("user_id", user.UserId.ToString()).SetDestinations(Destinations.AccessToken));
            claims.AddClaim(new Claim("key_owner_id", identity.KeyOwnerId.ToString()).SetDestinations(Destinations.AccessToken));
            claims.AddClaim(new Claim("api_key_stamp", identity.ApiKeyStamp).SetDestinations(Destinations.AccessToken));
            claims.AddClaim(new Claim("key_owner_stamp", identity.KeyOwnerStamp).SetDestinations(Destinations.AccessToken));
            var principal = new ClaimsPrincipal(claims);
            principal.SetScopes(request.GetScopes());
            principal.SetResources(options.Resource);
            return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }
        var app = await applications.FindByClientIdAsync(request.ClientId!, cancellationToken);
        var name = app is null ? request.ClientId! : await applications.GetDisplayNameAsync(app, cancellationToken) ?? request.ClientId!;
        // 戻り先（LocalRedirect）は PathBase を含む URL にする。
        var info = new AuthorizationInfo(Request.PathBase + Request.Path + Request.QueryString, request.RedirectUri!, name);
        // Pleasanter ログインだけが有効なら、API キーの画面を出さずに本人確認へ進む。
        if (!options.UsesApiKeyLogin && !options.UsesPasswordLogin && !options.UsesOidcLogin && !options.UsesWindowsLogin && !options.UsesSamlLogin
            && !options.UsesPasskeyLogin)
        {
            return Redirect(SessionUrl(info));
        }

        // IdP 連携だけが有効なら、入力欄のない画面を挟まず、そのまま IdP へ進む。
        if (!options.UsesApiKeyLogin && !options.UsesPasswordLogin && !options.UsesPleasanterSessionLogin && !options.UsesWindowsLogin
            && !options.UsesPasskeyLogin)
        {
            // IdP 連携が 1 つだけのときだけ、そのまま進む。複数（OIDC と SAML の両方、追加の IdP を含む）あれば選ぶ画面を出す。
            if (options.IdpProviders() is [var only])
            {
                return Redirect(IdpStartUrl(only, info));
            }
        }

        return View("Consent", ViewFor(info));
    }

    // Pleasanter ログイン再利用モード。利用者の Cookie（転送を許した名前だけ）で本人を確認する。
    // 未ログインなら Pleasanter のログインへ転送し、ログイン後にこのパスへ戻す。Cookie・応答本文は保存・記録しない。
    [HttpGet("/account/pleasanter")]
    public async Task<IActionResult> PleasanterLogin([FromQuery] string? requestTicket, CancellationToken cancellationToken)
    {
        if (!options.UsesPleasanterSessionLogin)
        {
            return NotFound();
        }

        var info = Unprotect<AuthorizationInfo>(requestTicket);
        if (info is null)
        {
            return BadRequest();
        }

        var (check, cookieSent) = await CheckSessionAsync(cancellationToken);
        if (check.Status == SessionCheck.NotLoggedIn)
        {
            // 一度ログインへ送っても戻ってなお未ログインなら、Cookie が届いていない構成の誤りなので、繰り返さない。
            if (info.Attempt >= 1)
            {
                logger.LogWarning("Pleasanter のログイン後も本人を確認できません（Cookie 送信 {CookieSent}）。"
                    + "ラッパーを Pleasanter と同じホスト名で公開し、Cookie が届く構成か確認してください。", cookieSent);
                return View("Consent", ViewFor(info, text["SessionNotConfirmed"].Value));
            }

            return Redirect(LoginRedirect(info with { Attempt = info.Attempt + 1 }));
        }

        if (check.Status != SessionCheck.Verified)
        {
            // 内部ログでは API 無効（403）と想定外の応答を区別し、利用者には一般的な案内だけを返す。
            logger.LogWarning("Pleasanter の本人確認ができません（{Status}、{Reason}）。API の有効化・テナントと利用者の API 禁止・IP 制限・接続先を確認してください。",
                check.Status, check.FailureReason);
            return View("Consent", ViewFor(info, text["SessionUnavailable"].Value));
        }

        var user = await VerifiedUserAsync(check, cancellationToken);
        if (user is null)
        {
            logger.LogWarning("Pleasanter の本人確認の結果が Users と一致しません（テナントまたは ID）。");
            return View("Consent", ViewFor(info, text["SessionUnavailable"].Value));
        }

        if (!user.CanUseApi(options.DatabaseNow))
        {
            logger.LogInformation("Pleasanter のログインを確認しましたが、利用できない状態です（UserId {UserId}）。", user.UserId);
            return View("Consent", ViewFor(info, text["SessionUnavailable"].Value));
        }

        if (string.IsNullOrWhiteSpace(user.ApiKey))
        {
            logger.LogInformation("Pleasanter のログインを確認しましたが、API キーが未発行です（UserId {UserId}）。", user.UserId);
            // 自動発行が有効なら、利用者が明示して実行する確認画面を出す。無効なら従来どおり案内だけ。
            return options.PleasanterSession.AllowCreateApiKey
                ? await CreateKeyOfferAsync(info, user, cancellationToken)
                : View("Consent", ViewFor(info, text["MissingKey"].Value));
        }

        logger.LogInformation("Pleasanter のログインを確認しました（UserId {UserId}）。", user.UserId);
        // API キーモード以外では本人のキーを使う（共通アカウントは廃止。#301）。
        return await ConsentViewAsync(info, user, BridgeOptions.PleasanterSessionMode, cancellationToken);
    }

    // API キーは OAuth エンドポイントへ送らず、プロトコルのログに混入させない。
    [HttpPost("/account/login")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login([FromForm] string? requestTicket, [FromForm] string? decision,
        CancellationToken cancellationToken)
    {
        if (!options.UsesApiKeyLogin)
        {
            return NotFound();
        }

        // API キーはアクションの引数にしない。MVC は Trace レベルで引数の値を記録するため、引数にするとログの設定次第で
        // API キーが残る（#238）。フォームから直接読み、ローカル変数だけで扱う。
        var apiKey = (await Request.ReadFormAsync(cancellationToken))["apiKey"].ToString();
        var info = Unprotect<AuthorizationInfo>(requestTicket);
        if (info is null)
        {
            return BadRequest();
        }

        if (decision == "deny")
        {
            return Denied(info);
        }

        var attemptId = "api-key-ip:" + (HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");
        var lease = decision != "login" || string.IsNullOrEmpty(apiKey) || apiKey.Length > 1024
            ? null
            : await guard.TryAcquireAsync(LoginAttempts.ApiKey(options.TenantId, attemptId), cancellationToken);
        if (lease is null || apiKey is null)
        {
            return View("Consent", ViewFor(info, text["LoginFailed"].Value));
        }

        var authenticated = await users.FindByApiKeyAsync(options.TenantId, apiKey, cancellationToken);
        if (authenticated is null || !authenticated.VerifyApiKey(apiKey) || !authenticated.CanUseApi(options.DatabaseNow))
        {
            return View("Consent", ViewFor(info, text["LoginFailed"].Value));
        }

        await lease.ReleaseAsync(cancellationToken);
        // TOTP の 2 段階目が有効なら、同意の前にコードの入力を挟む（AuthorizationController.Totp.cs）。
        if (options.Totp.Enabled)
        {
            return TotpPrompt(info, authenticated);
        }

        return await ConsentViewAsync(info, authenticated, BridgeOptions.ApiKeyMode, cancellationToken);
    }

    // ID／パスワードモード（規約 7 の特例 1）。パスワードはこの POST だけで受け、OAuth のエンドポイントへは送らない。
    // 検証の直後に参照を手放し、ログ・状態・トークン・エラーへ出さない。失敗の理由は利用者に区別して見せない。
    [HttpPost("/account/password")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> PasswordLogin([FromForm] string? requestTicket, [FromForm] string? decision, CancellationToken cancellationToken)
    {
        // ID とパスワードはアクションの引数にしない。MVC は Trace レベルで引数の値を記録するため、引数にすると
        // ログの設定次第でパスワードが残る。フォームから直接読み、ローカル変数だけで扱う。
        var form = await Request.ReadFormAsync(cancellationToken);
        var loginId = form["loginId"].ToString();
        var password = form["password"].ToString();
        if (!options.UsesPasswordLogin || passwordLogin is null)
        {
            return NotFound();
        }

        var info = Unprotect<AuthorizationInfo>(requestTicket);
        if (info is null)
        {
            return BadRequest();
        }

        if (decision == "deny")
        {
            return Denied(info);
        }

        var limits = options.PasswordLogin;
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var normalized = loginId.Trim().ToLowerInvariant();
        var rules = new List<AttemptRule> { new($"pw-ip:{ip}", limits.MaxAttemptsPerIp) };
        if (normalized.Length is > 0 and <= 256)
        {
            // 存在しない ID も同じ鍵で数える（ID の存在を応答で区別させない）。
            rules.Add(new($"pw-idip:{options.TenantId}:{normalized}|{ip}", limits.MaxAttemptsPerLoginIdAndIp));
            rules.Add(new($"pw-id:{options.TenantId}:{normalized}", limits.MaxAttemptsPerLoginId));
        }

        // どれか 1 つでも上限なら、どの鍵も数えずに拒否する。
        var lease = await guard.TryAcquireAsync(rules, cancellationToken);
        if (lease is null)
        {
            logger.LogWarning("パスワードログインの試行回数が上限に達しました（接続元 {Ip}）。", ip);
            return View("Consent", ViewFor(info, text["PasswordLimited"].Value));
        }

        if (decision != "login" || !passwordLogin.IsAcceptableInput(loginId, password))
        {
            return View("Consent", ViewFor(info, text["PasswordLoginFailed"].Value));
        }

        // 検証が済んだらパスワードの参照を手放す（この先で使わない）。
        var result = await passwordLogin.AuthenticateAsync(loginId, password, cancellationToken);
        password = "";
        if (result.Status == PasswordLoginStatus.Failed)
        {
            logger.LogInformation("パスワードログインに失敗しました（経路 {Route}、{Reason}、接続元 {Ip}）。", result.Route, result.Reason, ip);
            return View("Consent", ViewFor(info, text["PasswordLoginFailed"].Value));
        }

        await lease.ReleaseAsync(cancellationToken);

        if (result.Status == PasswordLoginStatus.PasswordExpired)
        {
            logger.LogInformation("パスワードログインは認証できましたが、パスワードの期限が切れています（経路 {Route}）。", result.Route);
            return View("Consent", ViewFor(info, text["PasswordExpired"].Value));
        }

        var user = result.User!;
        // 自動発行（特例 2(c)）が有効なら、2 段階目と許可の判定のあと（ConsentViewAsync）で発行する。
        if (string.IsNullOrWhiteSpace(user.ApiKey) && !options.AutoIssueApiKey.Enabled)
        {
            logger.LogInformation("パスワードログインを確認しましたが、API キーが未発行です（UserId {UserId}）。", user.UserId);
            return View("Consent", ViewFor(info, text["MissingKeyPassword"].Value));
        }

        logger.LogInformation("パスワードログインを確認しました（UserId {UserId}、経路 {Route}）。", user.UserId, result.Route);
        // TOTP の 2 段階目が有効なら、同意の前にコードの入力を挟む（AuthorizationController.Totp.cs）。
        if (options.PasswordTotpEnabled)
        {
            return await SecondFactorStepAsync(info, user, BridgeOptions.IdPassMode, cancellationToken, result.Route);
        }

        return await ConsentViewAsync(info, user, BridgeOptions.IdPassMode, cancellationToken, idPassRoute: result.Route);
    }

    // 自動発行の証左の経路（McpServer と同じ名前）。パスワードは、LDAP とローカルのどちらで通ったかで分ける。
    private string IdPassIssueRoute(string? route) => route switch
    {
        "LDAP" => "login_ldap",
        "Local" => "login_local",
        _ => options.PasswordLogin.UsesLdap && !options.PasswordLogin.FallsBackToLocal ? "login_ldap" : "login_local"
    };

    // idPassRoute は ID／パスワードモードで通った経路（PasswordLoginResult.Route の LDAP・Local）。
    private async Task<IActionResult> ConsentViewAsync(AuthorizationInfo info, PleasanterUser user,
        string mode, CancellationToken cancellationToken, bool totpVerified = false, string provider = "", bool totpWaived = false,
        string idPassRoute = "")
    {
        // 2 段階目を通っていない API キー・ID／パスワード・Windows のログインは、同意へ進ませない。
        if (!TotpSatisfied(mode, totpVerified, totpWaived))
        {
            return View("Consent", ViewFor(info, text["LoginFailed"].Value));
        }

        // テナントの許可 IP アドレス（全ログインモード共通）。キーの自動発行より前に確かめる。
        if (await contractIp.CheckAsync(user.UserId, HttpContext.Connection.RemoteIpAddress, "consent", cancellationToken)
            != ContractIpVerdict.Allowed)
        {
            return View("Consent", ViewFor(info, text["AccessDenied"].Value));
        }

        // 許可画面の前の判定（全ログインモード共通）。拒否の理由は画面で区別せず、ログに分類と数値の UserId だけ残す。
        var verdict = await access.CheckAsync(user, cancellationToken);
        if (!verdict.IsAllowed)
        {
            logger.LogInformation("許可・拒否リストにより接続を拒否しました（地点 consent、モード {Mode}、分類 {Reason}、UserId {UserId}）。",
                mode, verdict.Reason, user.UserId);
            return View("Consent", ViewFor(info, text["AccessDenied"].Value));
        }

        if (string.IsNullOrWhiteSpace(user.ApiKey))
        {
            // キーのない利用者は、自動発行（規約 7 の特例 2(c)、#388）が使える経路でだけ、ここで発行してから進む。
            var issued = await AutoIssueApiKeyAsync(user, mode, provider, idPassRoute,
                Hash(new Uri("http://localhost" + info.AuthorizationUrl).Query)[..16], cancellationToken);
            if (issued.User is null)
            {
                return View("Consent", ViewFor(info, issued.Error));
            }

            user = issued.User;
        }

        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await state.CreateConsentAsync(nonce, cancellationToken);
        // 本人のキーだけを使うため、KeyOwnerId は常に本人。トークンの claim（key_owner_*）は、発行済みのトークンとの互換のために残す。
        var approved = new ApprovedIdentity(user.TenantId, user.UserId, user.UserId,
            McpProxy.Stamp(user.ApiKey), McpProxy.Stamp(user.ApiKey), Hash(new Uri("http://localhost" + info.AuthorizationUrl).Query), nonce, mode, totpVerified, provider, totpWaived);
        return View("Consent", ViewFor(info) with
        {
            ActionUrl = CultureUrl("/account/consent"), Ticket = Protect(approved), LoginId = user.LoginId,
            KeyDescription = text["PersonalPermission"].Value
        });
    }

    [HttpPost("/account/consent")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Consent([FromForm] string? ticket, [FromForm] string? requestTicket, [FromForm] string? decision,
        CancellationToken cancellationToken)
    {
        var info = Unprotect<AuthorizationInfo>(requestTicket);
        var identity = Unprotect<ApprovedIdentity>(ticket);
        if (info is null || identity is null)
        {
            return BadRequest();
        }

        if (identity.RequestHash != Hash(new Uri("http://localhost" + info.AuthorizationUrl).Query))
        {
            return BadRequest();
        }

        if (decision != "approve")
        {
            await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
            return Denied(info);
        }

        if (identity.LoginMode == BridgeOptions.PleasanterSessionMode)
        {
            // 確認画面の表示後にログアウト・別人へ切り替えた場合に、前の利用者の許可を通さない。
            var (check, _) = await CheckSessionAsync(cancellationToken);
            if (!options.UsesPleasanterSessionLogin || check.Status != SessionCheck.Verified || check.UserId != identity.UserId
                || (check.TenantId is { } tenant && tenant != identity.TenantId))
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                logger.LogWarning("同意の確定時に Pleasanter のログイン状態が変わっていたため拒否しました（{Status}、{Reason}）。", check.Status, check.FailureReason);
                return View("Consent", ViewFor(info, text["SessionChanged"].Value));
            }
        }
        else if (identity.LoginMode == BridgeOptions.IdPassMode)
        {
            if (!options.UsesPasswordLogin || !TotpSatisfied(identity.LoginMode, identity.TotpVerified, identity.TotpWaived))
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode == BridgeOptions.OidcMode)
        {
            if (!ProviderActive(identity.Provider, BridgeOptions.OidcMode))
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode == BridgeOptions.WindowsMode)
        {
            if (!options.UsesWindowsLogin || !TotpSatisfied(identity.LoginMode, identity.TotpVerified, identity.TotpWaived))
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode == BridgeOptions.PasskeyMode)
        {
            if (!options.UsesPasskeyLogin)
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode == BridgeOptions.SamlMode)
        {
            if (!ProviderActive(identity.Provider, BridgeOptions.SamlMode))
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode != BridgeOptions.ApiKeyMode)
        {
            return BadRequest();
        }
        else if (options.Totp.Enabled && !identity.TotpVerified)
        {
            await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
            return BadRequest();
        }
        Response.Cookies.Append(ApprovalCookie, ticket!, CookieOptions());
        return LocalRedirect(info.AuthorizationUrl);
    }

    [HttpPost("/connect/token")]
    [IgnoreAntiforgeryToken]
    public async Task<IActionResult> Exchange(CancellationToken cancellationToken)
    {
        var request = HttpContext.GetOpenIddictServerRequest()!;
        if (!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
        {
            return Reject(Errors.UnsupportedGrantType);
        }

        if (request.GetResources().Any(resource => resource != options.Resource))
        {
            return Reject(Errors.InvalidTarget);
        }

        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result.Principal is not { } principal || !McpProxy.TryIdentity(principal, out var tenant, out var userId, out var ownerId)
            || tenant != options.TenantId)
        {
            return Reject(Errors.InvalidGrant);
        }

        var user = await users.FindByIdAsync(tenant, userId, cancellationToken);
        // 共通アカウントで発行されたトークン（本人と中継先が違うもの）は更新せず、接続し直してもらう。監査には理由だけ残す。
        if (ownerId != userId)
        {
            logger.LogWarning("共通アカウントの廃止により、トークンの更新を拒否しました（接続し直しが必要。UserId {UserId}、KeyOwnerId {OwnerId}）。", userId, ownerId);
            return Reject(Errors.InvalidGrant);
        }

        if (user is null || !user.CanUseApi(options.DatabaseNow) || McpProxy.Stamp(user.ApiKey) != principal.FindFirstValue("api_key_stamp")
            || !HasKey(user, ownerId, principal.FindFirstValue("key_owner_stamp") ?? ""))
        {
            return Reject(Errors.InvalidGrant);
        }

        // 更新トークンでの再発行も、許可・拒否リストの拒否で止める。
        if (!await AccessAllowedAsync(user, "token", cancellationToken))
        {
            return Reject(Errors.InvalidGrant);
        }

        // 接続元は、トークンを要求した側（MCP クライアント）。読めないときは invalid_grant にせず、更新トークンを残す。
        var tokenIp = await contractIp.CheckAsync(user.UserId, HttpContext.Connection.RemoteIpAddress, "token", cancellationToken);
        if (tokenIp != ContractIpVerdict.Allowed)
        {
            return tokenIp == ContractIpVerdict.Denied ? Reject(Errors.InvalidGrant) : StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private bool ValidRequest(OpenIddictRequest request) => request.CodeChallengeMethod == CodeChallengeMethods.Sha256
        && request.GetScopes().Contains("mcp") && request.GetScopes().All(s => s is "mcp" or Scopes.OfflineAccess)
        && request.GetResources().All(resource => resource == options.Resource);
    // コードの発行・トークンの更新の時点の許可・拒否の判定。規則がなければ何も読まない。
    private async Task<bool> AccessAllowedAsync(PleasanterUser user, string point, CancellationToken cancellationToken)
    {
        if (!access.IsActive)
        {
            return true;
        }

        var verdict = await access.CheckAsync(user, cancellationToken);
        if (!verdict.IsAllowed)
        {
            logger.LogInformation("許可・拒否リストにより拒否しました（地点 {Point}、分類 {Reason}、UserId {UserId}）。",
                point, verdict.Reason, user.UserId);
        }

        return verdict.IsAllowed;
    }

    private bool HasKey(PleasanterUser user, int ownerId, string expectedStamp)
        => ownerId == user.UserId && user.CanUseApi(options.DatabaseNow) && !string.IsNullOrWhiteSpace(user.ApiKey)
            && McpProxy.Stamp(user.ApiKey) == expectedStamp;
    // ログイン中の API キーの自動発行（規約 7 の特例 2(c)、#388）。本人確認・2 段階目・許可の判定が済んだあとでだけ呼ぶ。
    // 利用者の共有 Cookie の経路（PleasanterSession）は特例 2(b) のまま、API キーの入力の経路は対象外。
    private async Task<(PleasanterUser? User, string Error)> AutoIssueApiKeyAsync(PleasanterUser user, string mode, string provider,
        string idPassRoute, string correlationId, CancellationToken cancellationToken)
    {
        var (route, missingKey) = mode switch
        {
            BridgeOptions.IdPassMode => (IdPassIssueRoute(idPassRoute), "MissingKeyPassword"),
            BridgeOptions.OidcMode => ("login_idp_oidc", "MissingKeyOidc"),
            BridgeOptions.SamlMode => ("login_idp_saml", "MissingKeySaml"),
            BridgeOptions.WindowsMode => ("login_windows", "MissingKeyWindows"),
            _ => ("", "MissingKey")
        };
        var issuer = options.AutoIssueApiKey.Enabled && route.Length > 0
            ? HttpContext.RequestServices.GetService<LoginApiKeyIssuer>() : null;
        if (issuer is null)
        {
            logger.LogInformation("API キーが未発行のため、同意へ進めません（モード {Mode}、UserId {UserId}）。", mode, user.UserId);
            return (null, text[missingKey].Value);
        }

        var result = await issuer.IssueAsync(user, route, provider, correlationId, cancellationToken);
        return result.Status switch
        {
            _ when result.HasKey && result.User is not null => (result.User, ""),
            AutoIssueStatus.Denied => (null, text["AccessDenied"].Value),
            AutoIssueStatus.Refused => (null, text[missingKey].Value),
            _ => (null, text["CreateKeyFailed"].Value)
        };
    }

    private ConsentView ViewFor(AuthorizationInfo info, string? error = null)
    {
        // ブラウザーはフォームのリダイレクト先にも form-action を適用する。
        // OpenIddict が登録と完全一致を検証済みの戻り先だけを許可する。
        var callback = new Uri(info.RedirectUri).GetLeftPart(UriPartial.Authority);
        Response.Headers["Content-Security-Policy"] = $"default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; script-src 'self'; form-action 'self' {callback}; frame-ancestors 'none'; base-uri 'none'";
        return new(info.ClientName, info.RedirectUri, CultureUrl("/account/login"), options.PleasanterDisplayUrl,
            Protect(info with { Attempt = 0 }), error,
            ShowApiKey: options.UsesApiKeyLogin,
            PleasanterLoginUrl: options.UsesPleasanterSessionLogin ? Request.PathBase + "/account/pleasanter" : null,
            ShowPassword: options.UsesPasswordLogin, PasswordActionUrl: CultureUrl("/account/password"),
            IdpButtons: options.IdpProviders().Select(p => new IdpButton(p.Id, p.Protocol, Request.PathBase + p.StartPath, p.DisplayName, p.IsLegacy)).ToList(),
            WindowsActionUrl: options.UsesWindowsLogin ? CultureUrl(WindowsLoginOptions.StartPath) : null, WindowsLabel: options.Windows.DisplayName,
            PasskeyStartUrl: options.UsesPasskeyLogin ? CultureUrl("/account/passkey/start") : null);
    }

    // 転送を許した Cookie だけで本人を確認する（Cookie の選別と本人確認は SessionLink。#283）。
    // クライアント IP は信頼できるプロキシ経由の値だけを渡す。認証 Cookie がなければ Pleasanter を呼ばずに未ログインを返す。
    private async Task<(SessionResult Result, bool CookieSent)> CheckSessionAsync(CancellationToken cancellationToken)
    {
        var headers = Request.Headers.Cookie.Select(x => x ?? "").ToList();
        var clientIp = BridgeSetup.TrustedClientIp(options, HttpContext);
        // createapikey へ渡す Cookie も、本人確認と同じ選別で組み立てる。
        _sessionCookie = sso.GetForwardingCookie(headers);
        _sessionClientIp = clientIp?.ToString();
        var session = await sso.VerifyAsync(headers, clientIp, cancellationToken);
        if (session.Status == SessionCheck.Verified
            && !await PleasanterSessionPolicy.AllowsAsync(options, sso, headers, session, clientIp, cancellationToken))
        {
            session = session with { Status = SessionCheck.Failed };
        }

        return (session, _sessionCookie is not null);
    }

    // 応答のテナントと ID、ログイン ID を Users と突き合わせる。一致しなければ null。
    private async Task<PleasanterUser?> VerifiedUserAsync(SessionResult check, CancellationToken cancellationToken)
    {
        if (check.TenantId is { } tenant && tenant != options.TenantId)
        {
            return null;
        }

        var user = await users.FindByIdAsync(options.TenantId, check.UserId, cancellationToken);
        // SessionLink はログイン ID のない応答を確認済みにしないので、ログイン ID は常に照合する。
        if (user is null || !string.Equals(user.LoginId, check.LoginId, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return user;
    }

    private string SessionUrl(AuthorizationInfo info) => CultureUrl("/account/pleasanter") + "&requestTicket="
        + Uri.EscapeDataString(Protect(info, TimeSpan.FromMinutes(15)));

    // ログイン後の戻り先はパスだけにする（Pleasanter は絶対 URL を受け付けない）。TOTP やメールの確認に時間がかかるため、戻りの票は長めにする。
    private string LoginRedirect(AuthorizationInfo info) => options.PleasanterSession.LoginPath
        + "?ReturnUrl=" + Uri.EscapeDataString(SessionUrl(info));
    // PathBase（Issuer のサブパス）を含む URL にする。ルート配置では PathBase は空。
    private string CultureUrl(string path) => Request.PathBase + path + "?culture=" + Uri.EscapeDataString(System.Globalization.CultureInfo.CurrentUICulture.Name);
    private string Protect<T>(T data, TimeSpan? lifetime = null) => Protector<T>().Protect(JsonSerializer.Serialize(data), lifetime ?? TimeSpan.FromMinutes(5));
    private T? Unprotect<T>(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 16384)
        {
            return default;
        }

        try { return JsonSerializer.Deserialize<T>(Protector<T>().Unprotect(value)); }
        catch (Exception ex) when (ex is CryptographicException or JsonException or ArgumentException) { return default; }
    }
    private CookieOptions CookieOptions() => new() { HttpOnly = true, Secure = Request.IsHttps, SameSite = SameSiteMode.Strict,
        Path = Request.PathBase.HasValue ? Request.PathBase.Value : "/", MaxAge = TimeSpan.FromMinutes(2), IsEssential = true };
    private IActionResult Denied(AuthorizationInfo info)
    {
        var original = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri("http://localhost" + info.AuthorizationUrl).Query);
        return Redirect(Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(info.RedirectUri,
            new Dictionary<string, string?> { ["error"] = Errors.AccessDenied, ["state"] = original["state"].ToString() }));
    }
    private static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    private ForbidResult Reject(string error) => Forbid(new AuthenticationProperties(new Dictionary<string, string?>
    { [OpenIddictServerAspNetCoreConstants.Properties.Error] = error }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    private sealed record ApprovedIdentity(int TenantId, int UserId, int KeyOwnerId, string ApiKeyStamp, string KeyOwnerStamp, string RequestHash, string Nonce,
        string LoginMode = BridgeOptions.ApiKeyMode, bool TotpVerified = false, string Provider = "", bool TotpWaived = false);
    // Attempt は Pleasanter のログインへ転送した回数。Cookie が届かない構成での転送の繰り返しを止める。
    private sealed record AuthorizationInfo(string AuthorizationUrl, string RedirectUri, string ClientName, int Attempt = 0);
}
