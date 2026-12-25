using System.Collections.Specialized;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

// IdP 起点の SLO（#464）。IdP の署名した LogoutRequest を受け、その利用者のトークンと認可をすべて失効させて、署名した LogoutResponse を返す。
// ラッパーは Web のログインのセッションを持たないため、失効させるのは OAuth のトークン。ラッパーからログアウトを始める操作（SP 起点）はない。
// 署名した要求だけを信用するので、ブラウザーの Cookie やアンチフォージェリは使わない。
public sealed partial class AuthorizationController
{
    [HttpGet(SamlLoginOptions.SloPath)]
    public Task<IActionResult> SamlLogout(CancellationToken cancellationToken) => SamlLogoutAsync(IdpProvider.LegacySamlId, cancellationToken);

    [HttpPost(SamlLoginOptions.SloPath)]
    [IgnoreAntiforgeryToken]
    [RequestSizeLimit(SamlProtocol.MaxResponseChars + 8192)]
    [RequestFormLimits(ValueLengthLimit = SamlProtocol.MaxResponseChars + 1024, ValueCountLimit = 8, MultipartBodyLengthLimit = 1024)]
    public Task<IActionResult> SamlLogoutPost(CancellationToken cancellationToken) => SamlLogoutAsync(IdpProvider.LegacySamlId, cancellationToken);

    [HttpGet("/account/saml/{providerId}/slo")]
    public Task<IActionResult> SamlLogoutFor(string providerId, CancellationToken cancellationToken) => SamlLogoutAsync(providerId, cancellationToken);

    [HttpPost("/account/saml/{providerId}/slo")]
    [IgnoreAntiforgeryToken]
    [RequestSizeLimit(SamlProtocol.MaxResponseChars + 8192)]
    [RequestFormLimits(ValueLengthLimit = SamlProtocol.MaxResponseChars + 1024, ValueCountLimit = 8, MultipartBodyLengthLimit = 1024)]
    public Task<IActionResult> SamlLogoutPostFor(string providerId, CancellationToken cancellationToken) => SamlLogoutAsync(providerId, cancellationToken);

    private async Task<IActionResult> SamlLogoutAsync(string providerId, CancellationToken cancellationToken)
    {
        if (FindProvider(providerId, BridgeOptions.SamlMode) is not { Saml.SingleLogout: true } provider)
        {
            return NotFound();
        }

        var saml = provider.Saml!;
        var message = new ITfoxtec.Identity.Saml2.Http.HttpRequest { Method = Request.Method, QueryString = Request.QueryString.Value };
        var values = new NameValueCollection();
        if (HttpMethods.IsPost(Request.Method))
        {
            if (!Request.HasFormContentType)
            {
                return SamlLogoutRejected(provider, "フォームではない");
            }

            var form = await Request.ReadFormAsync(cancellationToken);
            if (form["SAMLRequest"].Count != 1 || form["RelayState"].Count > 1 || form.ContainsKey("SAMLResponse"))
            {
                return SamlLogoutRejected(provider, "SAMLRequest が 1 つではない");
            }

            foreach (var item in form)
            {
                values.Add(item.Key, item.Value.ToString());
            }

            message.Form = values;
        }
        else
        {
            if (Request.Query["SAMLRequest"].Count != 1 || Request.Query.ContainsKey("SAMLResponse"))
            {
                return SamlLogoutRejected(provider, "SAMLRequest が 1 つではない");
            }

            foreach (var item in Request.Query)
            {
                values.Add(item.Key, item.Value.ToString());
            }

            message.Query = values;
        }

        var keys = HttpContext.RequestServices.GetRequiredService<SamlIdpKeyRegistry>().Get(provider.Id)!;
        if (await keys.GetAsync(cancellationToken) is not { } snapshot)
        {
            return SamlLogoutRejected(provider, "IdP の情報（有効な署名用の証明書）を得られない");
        }

        var spEntityId = provider.SamlSpEntityId(options);
        var read = SamlProtocol.ReadLogoutRequest(message, spEntityId, saml.IdpEntityId, snapshot.Certificates);
        if (read.Facts is null && read.SignatureFailure && await keys.RefreshForSignatureFailureAsync(cancellationToken)
            && await keys.GetAsync(cancellationToken) is { } refreshed)
        {
            snapshot = refreshed;
            read = SamlProtocol.ReadLogoutRequest(message, spEntityId, saml.IdpEntityId, snapshot.Certificates);
        }

        if (read.Facts is not { } facts)
        {
            return SamlLogoutRejected(provider, read.Failure!);
        }

        var skew = TimeSpan.FromSeconds(saml.ClockSkewSeconds);
        if (SamlRules.CheckLogout(facts, provider.SamlSloUrl(options), skew, DateTime.UtcNow) is { } violation)
        {
            return SamlLogoutRejected(provider, violation);
        }

        // 同じ要求は 1 回だけ。印は、受け付ける新しさの幅（前後の許容差を含む）より長く残す。
        try
        {
            await state.CreateConsentAsync("saml-logout:" + provider.Id + ":" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(facts.Id))),
                cancellationToken, SamlRules.LogoutRequestMaxAge + skew + skew + TimeSpan.FromMinutes(1));
        }
        catch (Exception ex) when (ex is Microsoft.EntityFrameworkCore.DbUpdateException or InvalidOperationException)
        {
            return SamlLogoutRejected(provider, "同じ要求が使用済み（再生）");
        }

        var user = await HttpContext.RequestServices.GetRequiredService<IdpUserResolver>()
            .FindForLogoutAsync(facts.NameId, saml.Match, saml.UserMappings, cancellationToken);
        if (user is not null)
        {
            var subject = $"{user.TenantId}:{user.UserId}";
            var tokens = await HttpContext.RequestServices.GetRequiredService<IOpenIddictTokenManager>().RevokeBySubjectAsync(subject, cancellationToken);
            await HttpContext.RequestServices.GetRequiredService<IOpenIddictAuthorizationManager>().RevokeBySubjectAsync(subject, cancellationToken);
            logger.LogInformation("SAML の SLO でトークンを失効させました（ID {ProviderId}、UserId {UserId}、件数 {Count}）。", provider.Id, user.UserId, tokens);
        }
        else
        {
            logger.LogInformation("SAML の SLO の利用者が Users にありません（ID {ProviderId}）。", provider.Id);
        }

        if (snapshot.SingleLogoutUrl is not { } sloUrl)
        {
            return Content("Signed out.", "text/plain; charset=utf-8");
        }

        var relayState = facts.RelayState is { Length: > 0 and <= 1024 } value ? value : null;
        return Redirect(SamlProtocol.CreateLogoutResponse(spEntityId, saml.IdpEntityId, sloUrl, keys.SpKeys, facts.Id, relayState, user is not null));
    }

    private ContentResult SamlLogoutRejected(IdpProvider provider, string reason)
    {
        logger.LogInformation("SAML の LogoutRequest を拒否しました（ID {ProviderId}、分類 {Reason}）。", provider.Id, reason);
        Response.StatusCode = StatusCodes.Status400BadRequest;
        return Content("The sign-out request could not be confirmed.", "text/plain; charset=utf-8");
    }
}
