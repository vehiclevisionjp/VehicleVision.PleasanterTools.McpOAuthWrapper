using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

// SAML 連携ログインモード（#255）の画面側。パスワードは扱わない。
// 流れ: 認可画面のボタン（GET /account/saml。AuthnRequest を作って IdP へ転送し、要求の ID・RelayState を保護した Cookie に入れる）→
// IdP での本人確認 → ACS（POST /account/saml/acs。署名・条件・要求との対応を検証して Users に対応付ける）→
// 完了（GET /account/saml/complete。使い捨ての票を確かめ、既存の同意・許可・拒否の判定へ合流する）。OIDC と同じ票で引き渡す。
public sealed partial class AuthorizationController
{
    // 開始から戻りまでの対応づけ。Cookie の中身（保護済み）で、IdP の応答に含まれる値と照らす。応答の内容は入れない。
    private sealed record SamlPending(AuthorizationInfo Info, string RequestId, string RelayState, string Culture, string Provider = "", DateTime IssuedUtc = default);

    private const int SamlPendingMinutes = 15;

    // IdP から本製品への戻りは、別のサイト（IdP）からの POST になる。HTTPS では SameSite=None（Secure）でなければ Cookie が届かない。
    // HTTP（ローカル開発専用）は SameSite=Lax。Path は IdP ごとの ACS に限り、Cookie の名前も IdP ごとに分ける（取り違えの防止）。
    private string SamlCookieName(IdpProvider provider) => (Request.IsHttps ? "__Secure-McpBridge.Saml" : "McpBridge.Saml") + provider.SamlCookieSuffix;

    private CookieOptions SamlCookieOptions(IdpProvider provider) => new()
    {
        HttpOnly = true, Secure = Request.IsHttps, SameSite = Request.IsHttps ? SameSiteMode.None : SameSiteMode.Lax,
        Path = Request.PathBase + provider.SamlAcsPath, MaxAge = TimeSpan.FromMinutes(SamlPendingMinutes), IsEssential = true
    };

    [HttpGet(SamlLoginOptions.StartPath)]
    public Task<IActionResult> SamlLogin([FromQuery] string? requestTicket, CancellationToken cancellationToken)
        => SamlStartAsync(IdpProvider.LegacySamlId, requestTicket, cancellationToken);

    [HttpGet("/account/saml/{providerId}")]
    public Task<IActionResult> SamlLoginFor(string providerId, [FromQuery] string? requestTicket, CancellationToken cancellationToken)
        => SamlStartAsync(providerId, requestTicket, cancellationToken);

    private async Task<IActionResult> SamlStartAsync(string providerId, string? requestTicket, CancellationToken cancellationToken)
    {
        var provider = FindProvider(providerId, BridgeOptions.SamlMode);
        if (provider is null)
        {
            return NotFound();
        }

        var info = Unprotect<AuthorizationInfo>(requestTicket);
        if (info is null)
        {
            return BadRequest();
        }

        var keys = HttpContext.RequestServices.GetRequiredService<SamlIdpKeyRegistry>().Get(provider.Id)!;
        var snapshot = await keys.GetAsync(cancellationToken);
        if (snapshot is null)
        {
            logger.LogWarning("SAML の IdP の情報（SSO の URL・有効な署名用の証明書）を得られません（ID {ProviderId}）。IdP のメタデータの取得先・証明書の有効期間を確認してください。", provider.Id);
            return View("Consent", ViewFor(info, text["SamlUnavailable"].Value));
        }

        var saml = provider.Saml!;
        var relay = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var (requestId, redirectUrl) = SamlProtocol.CreateRequest(provider.SamlSpEntityId(options), saml.IdpEntityId, snapshot.SsoUrl,
            provider.SamlAcsUrl(options), relay, saml.ForceReauthentication, keys.SpKeys);
        var pending = Protect(new SamlPending(info, requestId, relay, System.Globalization.CultureInfo.CurrentUICulture.Name, provider.Id, DateTime.UtcNow),
            TimeSpan.FromMinutes(SamlPendingMinutes));
        if (pending.Length > 3800)
        {
            logger.LogWarning("SAML の開始の Cookie が大きすぎます（認可要求の長さ）。");
            return View("Consent", ViewFor(info, text["SamlFailed"].Value));
        }

        Response.Cookies.Append(SamlCookieName(provider), pending, SamlCookieOptions(provider));
        return Redirect(redirectUrl);
    }

    // ACS。IdP からのブラウザー経由の POST は、別サイトからの送信になるためアンチフォージェリのトークンは使えない。
    // 代わりに、開始時の Cookie（保護済み）の RelayState と一致すること、要求の ID（InResponseTo）が一致して 1 回だけ使えることで、
    // 開始していないブラウザー・IdP 起点・再生の応答を拒否する。
    [HttpPost(SamlLoginOptions.AcsPath)]
    [IgnoreAntiforgeryToken]
    [RequestSizeLimit(SamlProtocol.MaxResponseChars + 8192)]
    [RequestFormLimits(ValueLengthLimit = SamlProtocol.MaxResponseChars + 1024, ValueCountLimit = 8, MultipartBodyLengthLimit = 1024)]
    public Task<IActionResult> SamlAcs(CancellationToken cancellationToken) => SamlAcsAsync(IdpProvider.LegacySamlId, cancellationToken);

    [HttpPost("/account/saml/{providerId}/acs")]
    [IgnoreAntiforgeryToken]
    [RequestSizeLimit(SamlProtocol.MaxResponseChars + 8192)]
    [RequestFormLimits(ValueLengthLimit = SamlProtocol.MaxResponseChars + 1024, ValueCountLimit = 8, MultipartBodyLengthLimit = 1024)]
    public Task<IActionResult> SamlAcsFor(string providerId, CancellationToken cancellationToken) => SamlAcsAsync(providerId, cancellationToken);

    private async Task<IActionResult> SamlAcsAsync(string providerId, CancellationToken cancellationToken)
    {
        var provider = FindProvider(providerId, BridgeOptions.SamlMode);
        if (provider is null)
        {
            return NotFound();
        }

        // IdP の画面から始まった応答は、開始の Cookie より先に振り分ける（有効にしたときだけ）。何も読み書きせず、案内だけを返す。
        // 本人が別のタブで開始した Cookie も消さない。
        if (provider.Saml!.ShowGuideForUnsolicitedResponse && await IsUnsolicitedSamlResponseAsync(cancellationToken))
        {
            logger.LogInformation("SAML の応答を拒否し、案内ページを返しました（ID {ProviderId}、分類 {Reason}）。", provider.Id, "saml_idp_initiated");
            return Content(GuidePage.Render(HttpContext, "SamlIdpInitiatedTitle", "SamlIdpInitiatedBody", "SamlIdpInitiatedNext"), "text/html; charset=utf-8");
        }

        // 開始の Cookie は、RelayState の一致を確かめた後に SamlVerifyAsync が消す（再生の足がかりを残さない）。
        // 検証の前には消さない。他のサイトから偽の POST を送られても、本人の開始の Cookie が消えてログインが失敗しないようにする。
        var cookie = Request.Cookies[SamlCookieName(provider)];
        var pending = Unprotect<SamlPending>(cookie);
        if (pending is null)
        {
            // 開始していないブラウザー・期限切れ・IdP 起点。戻り先を復元できないため、案内だけ返す。
            logger.LogInformation("SAML の応答を拒否しました（ID {ProviderId}、分類 開始の Cookie がない、または無効。IdP 起点・別のブラウザー・期限切れ）。", provider.Id);
            return SamlPlain();
        }

        // Cookie の中身が、この ACS の IdP で開始したものであること（別の IdP の Cookie の流用を拒否する）。
        if (ProviderIdOf(pending.Provider, BridgeOptions.SamlMode) != provider.Id)
        {
            logger.LogInformation("SAML の応答を拒否しました（ID {ProviderId}、分類 開始した IdP と違う）。", provider.Id);
            return SamlPlain();
        }

        string? reason;
        UserIdentityResult? identity = null;
        try
        {
            (reason, identity) = await SamlVerifyAsync(provider, pending, cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidDataException or BadHttpRequestException or IOException)
        {
            reason = "フォームを読めない";
        }

        if (identity is null)
        {
            logger.LogInformation("SAML のログインを拒否しました（ID {ProviderId}、分類 {Reason}）。", provider.Id, reason);
            return SamlComplete(pending, null);
        }

        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await state.CreateConsentAsync(IdpProvider.TicketMark(provider.Id, nonce), cancellationToken);
        var binding = IdpBinding.Issue(HttpContext, nonce, SamlLoginOptions.CompletePath, SameSiteMode.None);
        var ticket = HttpContext.RequestServices.GetRequiredService<IdpTicketProtector>()
            .Protect(new IdpIdentityTicket(identity.TenantId, identity.UserId, nonce, "SAML", provider.Id, binding));
        logger.LogInformation("SAML のログインを確認しました（UserId {UserId}）。IdP の ID は {ProviderId}。", identity.UserId, provider.Id);
        return SamlComplete(pending, ticket);
    }

    private async Task<bool> IsUnsolicitedSamlResponseAsync(CancellationToken cancellationToken)
    {
        if (!Request.HasFormContentType)
        {
            return false;
        }

        try
        {
            var form = await Request.ReadFormAsync(cancellationToken);
            var response = form["SAMLResponse"];
            return response.Count == 1 && response.ToString() is { Length: > 0 and <= SamlProtocol.MaxResponseChars } encoded
                && SamlRules.IsUnsolicitedResponse(encoded);
        }
        catch (Exception ex) when (ex is InvalidDataException or BadHttpRequestException or IOException)
        {
            return false;
        }
    }

    private sealed record UserIdentityResult(int TenantId, int UserId);

    // 応答を検証し、Users の 1 行へ対応付ける。失敗は理由の分類（値は含めない）を返す。
    private async Task<(string? Reason, UserIdentityResult? Identity)> SamlVerifyAsync(IdpProvider provider, SamlPending pending, CancellationToken cancellationToken)
    {
        if (!Request.HasFormContentType)
        {
            return ("フォームではない", null);
        }

        var form = await Request.ReadFormAsync(cancellationToken);
        if (form["SAMLResponse"].Count != 1 || form["RelayState"].Count != 1)
        {
            return ("SAMLResponse または RelayState が 1 つではない", null);
        }

        var response = form["SAMLResponse"].ToString();
        if (response.Length is 0 or > SamlProtocol.MaxResponseChars
            || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(form["RelayState"].ToString()), Encoding.UTF8.GetBytes(pending.RelayState)))
        {
            return ("RelayState が開始のものと違う、または応答の大きさが範囲外", null);
        }

        // 本人の開始の Cookie であることが RelayState で確かめられた。以降は成否にかかわらず使い切りにする。
        Response.Cookies.Delete(SamlCookieName(provider), SamlCookieOptions(provider));

        var keys = HttpContext.RequestServices.GetRequiredService<SamlIdpKeyRegistry>().Get(provider.Id)!;
        var snapshot = await keys.GetAsync(cancellationToken);
        if (snapshot is null)
        {
            return ("IdP の情報（有効な署名用の証明書）を得られない", null);
        }

        var saml = provider.Saml!;
        var expected = new SamlExpectation(saml.IdpEntityId, provider.SamlSpEntityId(options), provider.SamlAcsUrl(options), pending.RequestId,
            TimeSpan.FromSeconds(saml.ClockSkewSeconds), saml.RequireRecentAuthentication, pending.IssuedUtc);
        var read = SamlProtocol.Read(response, expected, snapshot.SsoUrl, snapshot.Certificates, keys.SpKeys);
        // 署名の検証に失敗したとき、IdP が署名鍵を入れ替えた直後かもしれない。メタデータを取り直して 1 回だけやり直す（間隔の制限あり）。
        if (read.Facts is null && read.SignatureFailure && await keys.RefreshForSignatureFailureAsync(cancellationToken)
            && await keys.GetAsync(cancellationToken) is { } refreshed)
        {
            read = SamlProtocol.Read(response, expected, refreshed.SsoUrl, refreshed.Certificates, keys.SpKeys);
        }

        if (read.Facts is null)
        {
            return (read.Failure, null);
        }

        if (SamlRules.Check(read.Facts, expected, DateTime.UtcNow) is { } violation)
        {
            return (violation, null);
        }

        // 再生の防止。要求の ID は 1 回だけ使える（重複する識別子は状態の保管先が拒否する）。
        // 印の寿命は、開始の Cookie の寿命（SamlPendingMinutes）に時計のずれと余裕を足したものにする。
        // 同意の票の既定（5 分）のままだと、5 分より後に正規の組（Cookie と応答）が再送されたとき、印が消えていて通りうる。
        try
        {
            var replayMarkLifetime = TimeSpan.FromMinutes(SamlPendingMinutes + 1) + TimeSpan.FromSeconds(saml.ClockSkewSeconds);
            await state.CreateConsentAsync("saml:" + (provider.IsLegacy ? "" : provider.Id + ":") + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(pending.RequestId))), cancellationToken, replayMarkLifetime);
        }
        catch (Exception ex) when (ex is Microsoft.EntityFrameworkCore.DbUpdateException or InvalidOperationException)
        {
            return ("同じ要求の応答が使用済み（再生）", null);
        }

        var attributeVerdict = saml.AttributeAccess.Evaluate(name => SamlRules.AttributeValues(read.Facts, name), null);
        if (IdpAttributeAccessOptions.Reason(attributeVerdict) is { } attributeReason)
        {
            return (attributeReason, null);
        }

        var result = await HttpContext.RequestServices.GetRequiredService<IdpUserResolver>()
            .ResolveAsync(SamlRules.MatchValues(read.Facts, saml.MatchAttribute), saml.Match, saml.UserMappings, cancellationToken);
        if (result.Status != IdpResolveStatus.Success)
        {
            return (result.Reason, null);
        }

        return (null, new UserIdentityResult(result.User!.TenantId, result.User.UserId));
    }

    private IActionResult SamlPlain()
    {
        Response.StatusCode = StatusCodes.Status400BadRequest;
        return Content("Sign-in could not be confirmed. Start the connection again from the app.", "text/plain; charset=utf-8");
    }

    // 結果（票。失敗なら null）とともに、完了のパスへ戻す。要求の票と言語は、開始時に保護した Cookie から復元したものを使う。
    private IActionResult SamlComplete(SamlPending pending, string? ticket)
    {
        var query = new Dictionary<string, string?>
        {
            ["requestTicket"] = Protect(pending.Info, TimeSpan.FromMinutes(SamlPendingMinutes)),
            ["culture"] = pending.Culture
        };
        if (ticket is not null)
        {
            query["ticket"] = ticket;
        }

        Response.Headers.Location = QueryHelpers.AddQueryString(Request.PathBase + SamlLoginOptions.CompletePath, query);
        return StatusCode(StatusCodes.Status303SeeOther);
    }

    [HttpGet(SamlLoginOptions.CompletePath)]
    public Task<IActionResult> SamlCompleteView([FromQuery] string? requestTicket, [FromQuery] string? ticket, CancellationToken cancellationToken)
        => options.UsesSamlLogin
            ? CompleteIdpAsync(requestTicket, ticket, BridgeOptions.SamlMode, "SAML", "SamlFailed", "MissingKeySaml", cancellationToken)
            : Task.FromResult<IActionResult>(NotFound());

    // この製品（SP）のメタデータ。IdP の管理者が登録に使う（EntityID・ACS の URL・アサーションの署名を要求すること）。
    [HttpGet(SamlLoginOptions.MetadataPath)]
    public IActionResult SamlMetadata() => SamlMetadataFor(IdpProvider.LegacySamlId);

    [HttpGet("/account/saml/{providerId}/metadata")]
    public IActionResult SamlMetadataFor(string providerId)
    {
        if (FindProvider(providerId, BridgeOptions.SamlMode) is not { } provider)
        {
            return NotFound();
        }

        var sp = HttpContext.RequestServices.GetRequiredService<SamlIdpKeyRegistry>().Get(provider.Id)!.SpKeys;
        return Content(SamlRules.BuildSpMetadata(provider.SamlSpEntityId(options), provider.SamlAcsUrl(options), sp.Signing?.RawData,
                sp.Decryption.Select(certificate => certificate.RawData).ToList(), sp.SignAuthnRequest,
                provider.Saml!.SingleLogout ? provider.SamlSloUrl(options) : null),
            "application/samlmetadata+xml; charset=utf-8");
    }
}
