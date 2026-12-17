using Microsoft.AspNetCore.Mvc;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

public sealed record TotpView(string ClientName, string RedirectUri, string ActionUrl, string PleasanterUrl,
    string RequestTicket, string Challenge, string LoginId, string? Error = null);

// API キーモードの 2 段階目（Pleasanter 登録済みの TOTP。#298）。既定は無効で、無効のときは画面も経路も現れない（404）。
// コードはアクションの引数にせず、フォームから直接読む（API キーと同じ理由。引数は Trace ログに残り得る）。
public sealed partial class AuthorizationController
{
    // API キーの確認が済んだことを示す短命の票。コードの入力を別の利用者・別のキーへ使い回させない。
    private sealed record TotpChallenge(int TenantId, int UserId, string ApiKeyStamp);

    private IActionResult TotpPrompt(AuthorizationInfo info, PleasanterUser user, string? error = null)
    {
        var view = ViewFor(info);
        return View("Totp", new TotpView(view.ClientName, view.RedirectUri, CultureUrl("/account/totp"), view.PleasanterUrl,
            view.RequestTicket, Protect(new TotpChallenge(user.TenantId, user.UserId, McpProxy.Stamp(user.ApiKey))), user.LoginId, error));
    }

    [HttpPost("/account/totp")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> TotpLogin([FromForm] string? requestTicket, [FromForm] string? challenge, [FromForm] string? decision,
        CancellationToken cancellationToken)
    {
        if (!options.Totp.Enabled || !options.UsesApiKeyLogin || totp is null)
        {
            return NotFound();
        }

        var code = (await Request.ReadFormAsync(cancellationToken))["code"].ToString();
        var info = Unprotect<AuthorizationInfo>(requestTicket);
        var ticket = Unprotect<TotpChallenge>(challenge);
        if (info is null || ticket is null || ticket.TenantId != options.TenantId)
        {
            return BadRequest();
        }

        if (decision == "deny")
        {
            return Denied(info);
        }

        var user = await users.FindByIdAsync(ticket.TenantId, ticket.UserId, cancellationToken);
        if (decision != "verify" || user is null || !user.CanUseApi(options.DatabaseNow) || McpProxy.Stamp(user.ApiKey) != ticket.ApiKeyStamp)
        {
            return View("Consent", ViewFor(info, text["LoginFailed"].Value));
        }

        var ipKey = "totp-ip:" + (HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");
        if (!await guard.TryAttemptKeyAsync(ipKey, options.Totp.MaxAttemptsPerIp, cancellationToken))
        {
            logger.LogWarning("TOTP の試行がクライアント IP の上限に達しました。");
            return View("Consent", ViewFor(info, text["TotpLimited"].Value));
        }

        var status = await totp.VerifyAsync(ticket.TenantId, ticket.UserId, code.Length > 16 ? null : code, cancellationToken);
        if (status == TotpStatus.Verified)
        {
            await guard.ReleaseKeyAsync(ipKey, cancellationToken);
            logger.LogInformation("TOTP を確認しました（UserId {UserId}）。", user.UserId);
            return await ConsentViewAsync(info, user, BridgeOptions.ApiKeyMode, cancellationToken, totpVerified: true);
        }

        // 監査には分類と数値の UserId だけ残す。コード・秘密は残さない。
        logger.LogWarning("TOTP の確認に失敗しました（分類 {Reason}、UserId {UserId}）。", status, user.UserId);
        return status switch
        {
            TotpStatus.Limited => View("Consent", ViewFor(info, text["TotpLimited"].Value)),
            TotpStatus.NotRegistered => TotpPrompt(info, user, text["TotpNotRegistered"].Value),
            TotpStatus.Unavailable => TotpPrompt(info, user, text["TotpUnavailable"].Value),
            _ => TotpPrompt(info, user, text["TotpFailed"].Value)
        };
    }
}
