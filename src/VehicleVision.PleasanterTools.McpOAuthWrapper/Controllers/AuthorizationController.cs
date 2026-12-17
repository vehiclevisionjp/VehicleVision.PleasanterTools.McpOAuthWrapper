using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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
    string PleasanterUrl, bool AllowSharedKey, string RequestTicket, string? Error = null,
    string? Ticket = null, string? LoginId = null, string? KeyDescription = null,
    bool ShowApiKey = true, string? PleasanterLoginUrl = null, bool ShowPassword = false, string? PasswordActionUrl = null,
    string? CreateKeyTicket = null, string? CreateKeyActionUrl = null,
    string? OidcLoginUrl = null, string? OidcLabel = null, string? WindowsActionUrl = null, string? WindowsLabel = null,
    string? SamlLoginUrl = null, string? SamlLabel = null);

[EnableRateLimiting("oauth")]
[RequestSizeLimit(16384)]
public sealed partial class AuthorizationController(BridgeOptions options, IPleasanterUserStore users,
    IOpenIddictApplicationManager applications, LoginGuard guard, IBridgeState state, IDataProtectionProvider protection,
    Microsoft.Extensions.Localization.IStringLocalizer<UiText> text, PleasanterSsoClient sso, IPleasanterApiKeyCreator creator,
    ILogger<AuthorizationController> logger, IAccessGate access, PasswordLoginService? passwordLogin = null)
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

            var user = await users.FindByIdAsync(identity.TenantId, identity.UserId, cancellationToken);
            if (user is null || !user.CanUseApi(options.DatabaseNow) || McpProxy.Stamp(user.ApiKey) != identity.ApiKeyStamp
                || !await HasKeyAsync(user, identity.KeyOwnerId, cancellationToken, identity.KeyOwnerStamp))
            {
                return Reject(Errors.AccessDenied);
            }

            // 同意のあとに許可・拒否リストが変わった場合に、コードを発行しない。
            if (!await AccessAllowedAsync(user, identity.KeyOwnerId, "authorize", cancellationToken))
            {
                return Reject(Errors.AccessDenied);
            }

            var claims = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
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
        if (!options.UsesApiKeyLogin && !options.UsesPasswordLogin && !options.UsesOidcLogin && !options.UsesWindowsLogin && !options.UsesSamlLogin)
        {
            return Redirect(SessionUrl(info));
        }

        // IdP 連携だけが有効なら、入力欄のない画面を挟まず、そのまま IdP へ進む。
        if (!options.UsesApiKeyLogin && !options.UsesPasswordLogin && !options.UsesPleasanterSessionLogin && !options.UsesWindowsLogin)
        {
            // IdP 連携が 1 つだけ（OIDC か SAML のどちらか）のときだけ、そのまま進む。両方あれば選ぶ画面を出す。
            if (options.UsesOidcLogin && !options.UsesSamlLogin)
            {
                return Redirect(OidcStartUrl(info));
            }

            if (options.UsesSamlLogin && !options.UsesOidcLogin)
            {
                return Redirect(SamlStartUrl(info));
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
        // 共通アカウントの選択は API キーモードだけ。ここでは本人のキーを使う。
        return await ConsentViewAsync(info, user, user, BridgeOptions.PleasanterSessionMode, cancellationToken);
    }

    // API キーは OAuth エンドポイントへ送らず、プロトコルのログに混入させない。
    [HttpPost("/account/login")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login([FromForm] string? keyMode, [FromForm] string? requestTicket, [FromForm] string? decision,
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
        if (decision != "login"
            || string.IsNullOrEmpty(apiKey) || apiKey.Length > 1024
            || !await guard.TryAttemptAsync(options.TenantId, attemptId, cancellationToken))
        {
            return View("Consent", ViewFor(info, text["LoginFailed"].Value));
        }

        var authenticated = await users.FindByApiKeyAsync(options.TenantId, apiKey, cancellationToken);
        if (authenticated is null || !authenticated.VerifyApiKey(apiKey) || !authenticated.CanUseApi(options.DatabaseNow))
        {
            return View("Consent", ViewFor(info, text["LoginFailed"].Value));
        }

        await guard.ReleaseAsync(options.TenantId, attemptId, cancellationToken);
        var ownerId = keyMode == "shared" ? options.SharedApiKeyUserId ?? 0 : authenticated.UserId;
        var owner = ownerId == authenticated.UserId ? authenticated : ownerId == options.SharedApiKeyUserId
            ? await users.FindByIdAsync(authenticated.TenantId, ownerId, cancellationToken) : null;
        if (owner is null || !owner.CanUseApi(options.DatabaseNow) || string.IsNullOrWhiteSpace(owner.ApiKey))
        {
            return View("Consent", ViewFor(info,
                text["MissingKey"].Value));
        }

        return await ConsentViewAsync(info, authenticated, owner, BridgeOptions.ApiKeyMode, cancellationToken);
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
        var keys = new List<string> { $"pw-ip:{ip}" };
        var capacities = new List<int> { limits.MaxAttemptsPerIp };
        if (normalized.Length is > 0 and <= 256)
        {
            // 存在しない ID も同じ鍵で数える（ID の存在を応答で区別させない）。
            keys.Add($"pw-idip:{options.TenantId}:{normalized}|{ip}");
            capacities.Add(limits.MaxAttemptsPerLoginIdAndIp);
            keys.Add($"pw-id:{options.TenantId}:{normalized}");
            capacities.Add(limits.MaxAttemptsPerLoginId);
        }

        var allowed = true;
        for (var i = 0; i < keys.Count && allowed; i++)
        {
            allowed = await guard.TryAttemptKeyAsync(keys[i], capacities[i], cancellationToken);
        }

        if (!allowed)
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

        foreach (var key in keys)
        {
            await guard.ReleaseKeyAsync(key, cancellationToken);
        }

        if (result.Status == PasswordLoginStatus.PasswordExpired)
        {
            logger.LogInformation("パスワードログインは認証できましたが、パスワードの期限が切れています（経路 {Route}）。", result.Route);
            return View("Consent", ViewFor(info, text["PasswordExpired"].Value));
        }

        var user = result.User!;
        if (string.IsNullOrWhiteSpace(user.ApiKey))
        {
            logger.LogInformation("パスワードログインを確認しましたが、API キーが未発行です（UserId {UserId}）。", user.UserId);
            return View("Consent", ViewFor(info, text["MissingKeyPassword"].Value));
        }

        logger.LogInformation("パスワードログインを確認しました（UserId {UserId}、経路 {Route}）。", user.UserId, result.Route);
        return await ConsentViewAsync(info, user, user, BridgeOptions.PasswordMode, cancellationToken);
    }

    private async Task<IActionResult> ConsentViewAsync(AuthorizationInfo info, PleasanterUser authenticated, PleasanterUser owner,
        string mode, CancellationToken cancellationToken)
    {
        // 許可画面の前の判定（全ログインモード共通）。拒否の理由は画面で区別せず、ログに分類と数値の UserId だけ残す。
        var verdict = await access.CheckAsync(authenticated, owner, cancellationToken);
        if (!verdict.IsAllowed)
        {
            logger.LogInformation("許可・拒否リストにより接続を拒否しました（地点 consent、モード {Mode}、対象 {Party}、分類 {Reason}、UserId {UserId}、KeyOwnerId {OwnerId}）。",
                mode, verdict.Party, verdict.Reason, authenticated.UserId, owner.UserId);
            return View("Consent", ViewFor(info, text["AccessDenied"].Value));
        }

        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await state.CreateConsentAsync(nonce, cancellationToken);
        var approved = new ApprovedIdentity(authenticated.TenantId, authenticated.UserId, owner.UserId,
            McpProxy.Stamp(authenticated.ApiKey), McpProxy.Stamp(owner.ApiKey), Hash(new Uri("http://localhost" + info.AuthorizationUrl).Query), nonce, mode);
        return View("Consent", ViewFor(info) with
        {
            ActionUrl = CultureUrl("/account/consent"), Ticket = Protect(approved), LoginId = authenticated.LoginId,
            KeyDescription = owner.UserId == authenticated.UserId ? text["PersonalPermission"].Value : text["SharedPermission"].Value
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
        else if (identity.LoginMode == BridgeOptions.PasswordMode)
        {
            if (!options.UsesPasswordLogin)
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode == BridgeOptions.OidcMode)
        {
            if (!options.UsesOidcLogin)
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode == BridgeOptions.WindowsMode)
        {
            if (!options.UsesWindowsLogin)
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode == BridgeOptions.SamlMode)
        {
            if (!options.UsesSamlLogin)
            {
                await state.ConsumeConsentAsync(identity.Nonce, cancellationToken);
                return BadRequest();
            }
        }
        else if (identity.LoginMode != BridgeOptions.ApiKeyMode)
        {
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
        if (user is null || !user.CanUseApi(options.DatabaseNow) || McpProxy.Stamp(user.ApiKey) != principal.FindFirstValue("api_key_stamp")
            || !await HasKeyAsync(user, ownerId, cancellationToken, principal.FindFirstValue("key_owner_stamp") ?? ""))
        {
            return Reject(Errors.InvalidGrant);
        }

        // 更新トークンでの再発行も、許可・拒否リストの拒否で止める。
        if (!await AccessAllowedAsync(user, ownerId, "token", cancellationToken))
        {
            return Reject(Errors.InvalidGrant);
        }

        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private bool ValidRequest(OpenIddictRequest request) => request.CodeChallengeMethod == CodeChallengeMethods.Sha256
        && request.GetScopes().Contains("mcp") && request.GetScopes().All(s => s is "mcp" or Scopes.OfflineAccess)
        && request.GetResources().All(resource => resource == options.Resource);
    // コードの発行・トークンの更新の時点の許可・拒否の判定。規則がなければ何も読まない。
    private async Task<bool> AccessAllowedAsync(PleasanterUser user, int ownerId, string point, CancellationToken cancellationToken)
    {
        if (!access.IsActive)
        {
            return true;
        }

        var owner = ownerId == user.UserId ? user : await users.FindByIdAsync(user.TenantId, ownerId, cancellationToken);
        if (owner is null)
        {
            return false;
        }

        var verdict = await access.CheckAsync(user, owner, cancellationToken);
        if (!verdict.IsAllowed)
        {
            logger.LogInformation("許可・拒否リストにより拒否しました（地点 {Point}、対象 {Party}、分類 {Reason}、UserId {UserId}、KeyOwnerId {OwnerId}）。",
                point, verdict.Party, verdict.Reason, user.UserId, ownerId);
        }

        return verdict.IsAllowed;
    }

    private async Task<bool> HasKeyAsync(PleasanterUser user, int ownerId, CancellationToken cancellationToken, string? expectedStamp = null)
    {
        if (ownerId != user.UserId && ownerId != options.SharedApiKeyUserId)
        {
            return false;
        }

        var owner = ownerId == user.UserId ? user : await users.FindByIdAsync(user.TenantId, ownerId, cancellationToken);
        return owner is not null && owner.CanUseApi(options.DatabaseNow) && !string.IsNullOrWhiteSpace(owner.ApiKey)
            && (expectedStamp is null || McpProxy.Stamp(owner.ApiKey) == expectedStamp);
    }
    private ConsentView ViewFor(AuthorizationInfo info, string? error = null)
    {
        // ブラウザーはフォームのリダイレクト先にも form-action を適用する。
        // OpenIddict が登録と完全一致を検証済みの戻り先だけを許可する。
        var callback = new Uri(info.RedirectUri).GetLeftPart(UriPartial.Authority);
        Response.Headers["Content-Security-Policy"] = $"default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; script-src 'self'; form-action 'self' {callback}; frame-ancestors 'none'; base-uri 'none'";
        return new(info.ClientName, info.RedirectUri, CultureUrl("/account/login"), options.PleasanterDisplayUrl,
            options.UsesApiKeyLogin && options.SharedApiKeyUserId.HasValue, Protect(info with { Attempt = 0 }), error,
            ShowApiKey: options.UsesApiKeyLogin,
            PleasanterLoginUrl: options.UsesPleasanterSessionLogin ? Request.PathBase + "/account/pleasanter" : null,
            ShowPassword: options.UsesPasswordLogin, PasswordActionUrl: CultureUrl("/account/password"),
            OidcLoginUrl: options.UsesOidcLogin ? Request.PathBase + "/account/oidc" : null, OidcLabel: options.Oidc.DisplayName,
            WindowsActionUrl: options.UsesWindowsLogin ? CultureUrl(WindowsLoginOptions.StartPath) : null, WindowsLabel: options.Windows.DisplayName,
            SamlLoginUrl: options.UsesSamlLogin ? Request.PathBase + SamlLoginOptions.StartPath : null, SamlLabel: options.Saml.DisplayName);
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
        return (await sso.VerifyAsync(headers, clientIp, cancellationToken), _sessionCookie is not null);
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
        string LoginMode = BridgeOptions.ApiKeyMode);
    // Attempt は Pleasanter のログインへ転送した回数。Cookie が届かない構成での転送の繰り返しを止める。
    private sealed record AuthorizationInfo(string AuthorizationUrl, string RedirectUri, string ClientName, int Attempt = 0);
}
