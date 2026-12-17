using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

// IdP 連携モード（OIDC。#214）の画面側。IdP との通信（探索・コード交換・署名などの検証）は OpenIdConnect ハンドラーが行い、
// 検証が済んだ結果だけが完了の受け口（/account/oidc/complete）へ届く。既存の同意・許可・拒否の判定へは ConsentViewAsync で合流する。
public sealed partial class AuthorizationController
{
    private string OidcStartUrl(AuthorizationInfo info) => CultureUrl("/account/oidc") + "&requestTicket="
        + Uri.EscapeDataString(Protect(info, TimeSpan.FromMinutes(15)));

    // 開始。IdP へ転送する（認可コード + PKCE。state・nonce・PKCE の検証値はハンドラーが Cookie と保護した state で結ぶ）。
    // IdP での多要素認証に時間がかかるため、戻りの票は長め（15 分）にする。
    [HttpGet("/account/oidc")]
    public async Task<IActionResult> OidcLogin([FromQuery] string? requestTicket, CancellationToken cancellationToken)
    {
        if (!options.UsesOidcLogin)
        {
            return NotFound();
        }

        var info = Unprotect<AuthorizationInfo>(requestTicket);
        if (info is null)
        {
            return BadRequest();
        }

        // IdP のメタデータを取得できないとき（停止・到達不能・証明書の不一致）は、利用者に分かる案内を出す。理由は内部ログにだけ残す。
        var oidcOptions = HttpContext.RequestServices.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>>()
            .Get(OidcLoginOptions.Scheme);
        try
        {
            if (oidcOptions.ConfigurationManager is { } manager)
            {
                await manager.GetConfigurationAsync(cancellationToken);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("IdP のメタデータを取得できません（IdP {Idp}、分類 {Type}）。IdP の稼働・接続先・TLS の証明書（CaCertificatePath）を確認してください。",
                options.Oidc.NormalizedAuthority, ex.GetType().Name);
            return View("Consent", ViewFor(info, text["OidcUnavailable"].Value));
        }

        var properties = new AuthenticationProperties { RedirectUri = Request.PathBase + OidcSetup.CompletePath };
        properties.Items[OidcSetup.RequestTicketItem] = Protect(info, TimeSpan.FromMinutes(15));
        properties.Items[OidcSetup.CultureItem] = System.Globalization.CultureInfo.CurrentUICulture.Name;
        return Challenge(properties, OidcLoginOptions.Scheme);
    }

    // 完了。IdP の結果を Users に対応付けた票（使い捨て・2 分）を受け、同意の画面へ進む。失敗は理由を区別せず、同じ案内にする。
    [HttpGet(OidcSetup.CompletePath)]
    public Task<IActionResult> OidcComplete([FromQuery] string? requestTicket, [FromQuery] string? ticket, CancellationToken cancellationToken)
        => options.UsesOidcLogin
            ? CompleteIdpAsync(requestTicket, ticket, BridgeOptions.OidcMode, "OIDC", "OidcFailed", "MissingKeyOidc", cancellationToken)
            : Task.FromResult<IActionResult>(NotFound());

    // IdP 連携（OIDC・SAML）の完了の共通処理。票の使い捨て・利用状態の読み直し・API キーの有無を確かめて、同意へ合流する。
    private async Task<IActionResult> CompleteIdpAsync(string? requestTicket, string? ticket, string mode, string label, string failedKey,
        string missingKeyKey, CancellationToken cancellationToken)
    {
        var info = Unprotect<AuthorizationInfo>(requestTicket);
        if (info is null)
        {
            return BadRequest();
        }

        var identity = HttpContext.RequestServices.GetRequiredService<IdpTicketProtector>().Unprotect(ticket);
        if (identity is null || identity.TenantId != options.TenantId || identity.Route != label
            || !await state.ConsumeConsentAsync(OidcSetup.TicketIdPrefix + identity.Nonce, cancellationToken))
        {
            return View("Consent", ViewFor(info, text[failedKey].Value));
        }

        // 票の発行から数十秒の間に変わった状態も、ここで読み直して確かめる。
        var user = await users.FindByIdAsync(identity.TenantId, identity.UserId, cancellationToken);
        if (user is null || !user.CanUseApi(options.DatabaseNow))
        {
            logger.LogInformation("{Route} のログインを確認しましたが、利用できない状態です（UserId {UserId}）。", label, identity.UserId);
            return View("Consent", ViewFor(info, text[failedKey].Value));
        }

        if (string.IsNullOrWhiteSpace(user.ApiKey))
        {
            logger.LogInformation("{Route} のログインを確認しましたが、API キーが未発行です（UserId {UserId}）。", label, user.UserId);
            return View("Consent", ViewFor(info, text[missingKeyKey].Value));
        }

        // 共通アカウントの選択は API キーモードだけ。ここでは本人のキーを使う。
        return await ConsentViewAsync(info, user, user, mode, cancellationToken);
    }
}
