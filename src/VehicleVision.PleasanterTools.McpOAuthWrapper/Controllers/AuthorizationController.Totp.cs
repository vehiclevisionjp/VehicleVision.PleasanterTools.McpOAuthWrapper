using Microsoft.AspNetCore.Mvc;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

public sealed record TotpView(string ClientName, string RedirectUri, string ActionUrl, string PleasanterUrl,
    string RequestTicket, string Challenge, string LoginId, string? Error = null, string SecurityNoteKey = "SecurityNoteTotp");

// API キーモード（#298）・ID／パスワードモード（#239）・Windows ログインモード（#416）の 2 段階目（Pleasanter 登録済みの TOTP）。既定は無効で、無効のときは画面も経路も現れない（404）。
// コードはアクションの引数にせず、フォームから直接読む（API キーと同じ理由。引数は Trace ログに残り得る）。
public sealed partial class AuthorizationController
{
    // 1 段階目（API キー、または ID とパスワード）の確認が済んだことを示す短命の票。コードの入力を別の利用者・別のキー・別のログインモードへ使い回させない。
    // ID とパスワードは入れない（照合の直後に破棄する）。Mode の既定は、旧形式（API キーモード）の票との互換。
    // IdPassRoute は ID／パスワードモードで通った経路（LDAP・Local）。自動発行の証左の経路に使う。
    private sealed record TotpChallenge(int TenantId, int UserId, string ApiKeyStamp, string Mode = BridgeOptions.ApiKeyMode, string IdPassRoute = "");

    // 2 段階目が掛かるログインモードか。
    private bool TotpApplies(string mode) => mode switch
    {
        BridgeOptions.ApiKeyMode => options.Totp.Enabled,
        BridgeOptions.IdPassMode => options.PasswordTotpEnabled,
        BridgeOptions.WindowsMode => options.WindowsTotpEnabled,
        _ => false
    };

    // そのログインモードで、TOTP を未登録の利用者を通す設定か。
    private bool TotpAllowsUnregistered(string mode) => mode switch
    {
        BridgeOptions.IdPassMode => options.PasswordLogin.Totp.AllowUnregistered,
        BridgeOptions.WindowsMode => options.Windows.Totp.AllowUnregistered,
        _ => false
    };

    // 2 段階目を満たしているか。waived は、未登録の利用者を許す設定（ID／パスワードと Windows のモード）で、登録がなくて通したことを表す。
    private bool TotpSatisfied(string mode, bool verified, bool waived)
        => !TotpApplies(mode) || verified || (waived && TotpAllowsUnregistered(mode));

    private IActionResult TotpPrompt(AuthorizationInfo info, PleasanterUser user, string? error = null, string mode = BridgeOptions.ApiKeyMode,
        string idPassRoute = "")
    {
        var view = ViewFor(info);
        return View("Totp", new TotpView(view.ClientName, view.RedirectUri, CultureUrl("/account/totp"), view.PleasanterUrl,
            view.RequestTicket, Protect(new TotpChallenge(user.TenantId, user.UserId, McpProxy.Stamp(user.ApiKey), mode, idPassRoute)), user.LoginId, error,
            mode switch
            {
                BridgeOptions.IdPassMode => "SecurityNoteTotpPassword",
                BridgeOptions.WindowsMode => "SecurityNoteTotpWindows",
                _ => "SecurityNoteTotp"
            }));
    }

    // ID／パスワードと Windows のモードで、本人の確認が済んだ利用者に 2 段階目を挟む。未登録は設定に従い、登録状況を読めないときは通さない。
    private async Task<IActionResult> SecondFactorStepAsync(AuthorizationInfo info, PleasanterUser user, string mode,
        CancellationToken cancellationToken, string idPassRoute = "")
    {
        if (totp is null)
        {
            return View("Consent", ViewFor(info, text["TotpUnavailable"].Value));
        }

        switch (await totp.CheckRegistrationAsync(user.TenantId, user.UserId, cancellationToken))
        {
            case TotpRegistration.Registered:
                return TotpPrompt(info, user, mode: mode, idPassRoute: idPassRoute);
            case TotpRegistration.NotRegistered when TotpAllowsUnregistered(mode):
                logger.LogInformation("TOTP が未登録の利用者のため、設定により 2 段階認証なしで進めます（モード {Mode}、UserId {UserId}）。", mode, user.UserId);
                return await ConsentViewAsync(info, user, mode, cancellationToken, totpWaived: true, idPassRoute: idPassRoute);
            case TotpRegistration.NotRegistered:
                logger.LogWarning("TOTP が未登録の利用者のため、{Kind}ログインを拒否しました（UserId {UserId}）。",
                    mode == BridgeOptions.IdPassMode ? "パスワード" : "Windows ", user.UserId);
                return View("Consent", ViewFor(info, text["TotpNotRegistered"].Value));
            default:
                return View("Consent", ViewFor(info, text["TotpUnavailable"].Value));
        }
    }

    [HttpPost("/account/totp")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> TotpLogin([FromForm] string? requestTicket, [FromForm] string? challenge, [FromForm] string? decision,
        CancellationToken cancellationToken)
    {
        if ((!(options.Totp.Enabled && options.UsesApiKeyLogin) && !options.PasswordTotpEnabled && !options.WindowsTotpEnabled) || totp is null)
        {
            return NotFound();
        }

        var code = (await Request.ReadFormAsync(cancellationToken))["code"].ToString();
        var info = Unprotect<AuthorizationInfo>(requestTicket);
        var ticket = Unprotect<TotpChallenge>(challenge);
        // 票の Mode は保護された値。その経路の 2 段階目が有効なときだけ受ける（ログインモードをまたいで使い回させない）。
        var modeActive = ticket?.Mode switch
        {
            BridgeOptions.ApiKeyMode => options.Totp.Enabled && options.UsesApiKeyLogin,
            BridgeOptions.IdPassMode => options.PasswordTotpEnabled,
            BridgeOptions.WindowsMode => options.WindowsTotpEnabled,
            _ => false
        };
        if (info is null || ticket is null || ticket.TenantId != options.TenantId || !modeActive)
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
        var lease = await guard.TryAcquireAsync([new(ipKey, options.Totp.MaxAttemptsPerIp)], cancellationToken);
        if (lease is null)
        {
            logger.LogWarning("TOTP の試行がクライアント IP の上限に達しました。");
            return View("Consent", ViewFor(info, text["TotpLimited"].Value));
        }

        var status = await totp.VerifyAsync(ticket.TenantId, ticket.UserId, code.Length > 16 ? null : code, cancellationToken);
        if (status == TotpStatus.Verified)
        {
            await lease.ReleaseAsync(cancellationToken);
            logger.LogInformation("TOTP を確認しました（UserId {UserId}）。", user.UserId);
            return await ConsentViewAsync(info, user, ticket.Mode, cancellationToken, totpVerified: true, idPassRoute: ticket.IdPassRoute);
        }

        // 利用者の上限で拒否した分は照合していないため、先に数えた接続元の 1 回分を戻す（#435）。
        if (status == TotpStatus.Limited)
        {
            await lease.ReleaseAsync(cancellationToken);
        }

        // 監査には分類と数値の UserId だけ残す。コード・秘密は残さない。
        logger.LogWarning("TOTP の確認に失敗しました（分類 {Reason}、UserId {UserId}）。", status, user.UserId);
        return status switch
        {
            TotpStatus.Limited => View("Consent", ViewFor(info, text["TotpLimited"].Value)),
            TotpStatus.NotRegistered => TotpPrompt(info, user, text["TotpNotRegistered"].Value, ticket.Mode),
            TotpStatus.Unavailable => TotpPrompt(info, user, text["TotpUnavailable"].Value, ticket.Mode),
            _ => TotpPrompt(info, user, text["TotpFailed"].Value, ticket.Mode)
        };
    }
}
