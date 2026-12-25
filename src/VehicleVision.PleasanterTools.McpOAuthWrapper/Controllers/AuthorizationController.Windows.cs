using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

// Windows ログインモード（統合 Windows 認証。#314）の画面側。資格情報（パスワード・チケット）はラッパーが見ない。
// OS（Negotiate）または IIS が検証した認証済みのログイン名だけを受け、Users.LoginId に対応付ける。
// 流れ: 認可画面のボタン（POST /account/windows/start。票とアンチフォージェリを検証）→
// GET /account/windows/return（本人確認を要求するのはここだけ）→ 既存の同意・許可・拒否の判定へ合流する。
public sealed partial class AuthorizationController
{
    // 戻りの票。保護の目的が AuthorizationInfo の票と別になる（型名で分かれる）ので、認可画面の票はそのまま使えない。
    private sealed record WindowsReturnTicket(AuthorizationInfo Info);

    // 要求を保護した票にして、本人確認の入口へ送る。Windows 認証の確認は、この次の GET だけで行う。
    [HttpPost(WindowsLoginOptions.StartPath)]
    [ValidateAntiForgeryToken]
    public IActionResult WindowsStart([FromForm] string? requestTicket)
    {
        if (!options.UsesWindowsLogin)
        {
            return NotFound();
        }

        var info = Unprotect<AuthorizationInfo>(requestTicket);
        if (info is null)
        {
            return BadRequest();
        }

        var token = Protect(new WindowsReturnTicket(info), TimeSpan.FromMinutes(10));
        return Redirect(CultureUrl(WindowsLoginOptions.ReturnPath) + "&t=" + Uri.EscapeDataString(token));
    }

    [HttpGet(WindowsLoginOptions.ReturnPath)]
    public async Task<IActionResult> WindowsReturn([FromQuery] string? t, CancellationToken cancellationToken)
    {
        if (!options.UsesWindowsLogin)
        {
            return NotFound();
        }

        var info = Unprotect<WindowsReturnTicket>(t)?.Info;
        if (info is null)
        {
            return BadRequest();
        }

        // IIS 配下なら IIS が、それ以外は Negotiate が本人確認する。X-Forwarded-User などのヘッダーは信じない。
        var scheme = options.Windows.EffectiveScheme();
        var authenticated = await HttpContext.AuthenticateAsync(scheme);
        if (!authenticated.Succeeded)
        {
            // 資格情報がない最初の要求は、401（WWW-Authenticate）で本人確認を求める通常の挑戦で、拒否ではない。
            // 資格情報が示されたのに認証できなかった（パスワード違いなど）場合は、拒否として残す。
            if (authenticated.Failure is not null)
            {
                logger.LogInformation("Windows ログインを拒否しました（分類 資格情報の検証に失敗、接続元 {Ip}）。",
                    HttpContext.Connection.RemoteIpAddress);
            }

            return Challenge(scheme);
        }

        var loginId = options.Windows.Resolve(authenticated.Principal, out var failure);
        if (loginId is null)
        {
            logger.LogInformation("Windows ログインを拒否しました（分類 {Reason}）。", failure);
            return View("Consent", ViewFor(info, text["WindowsFailed"].Value));
        }

        // Users に完全一致する 1 行を探す。未登録は拒否し、利用者は作らない（本体が初回アクセスで登録する）。
        // LoginIdAliases（#461）にドメインがあるときは、別名の形も候補に足す（既定は空で、候補は 1 つだけ）。
        var resolver = HttpContext.RequestServices.GetRequiredService<IdpUserResolver>();
        var aliases = options.Windows.AliasLoginIds(authenticated.Principal?.Identity?.Name);
        var result = aliases.Count == 0
            ? await resolver.ResolveAsync([loginId], options.Windows.Match, cancellationToken)
            : await resolver.ResolveAnyAsync([loginId, .. aliases], options.Windows.Match, cancellationToken);
        if (result.Status != IdpResolveStatus.Success)
        {
            logger.LogInformation("Windows ログインを拒否しました（分類 {Reason}）。", result.Reason);
            return View("Consent", ViewFor(info, text["WindowsFailed"].Value));
        }

        var user = result.User!;
        if (string.IsNullOrWhiteSpace(user.ApiKey) && !options.AutoIssueApiKey.Enabled)
        {
            // この経路には Pleasanter の Cookie がなく、createapikey は使えない（自動発行が有効なら ConsentViewAsync で発行する）。
            logger.LogInformation("Windows ログインを確認しましたが、API キーが未発行です（UserId {UserId}）。", user.UserId);
            return View("Consent", ViewFor(info, text["MissingKeyWindows"].Value));
        }

        logger.LogInformation("Windows ログインを確認しました（UserId {UserId}）。", user.UserId);
        // TOTP の 2 段階目が有効なら、同意の前にコードの入力を挟む（AuthorizationController.Totp.cs）。
        if (options.WindowsTotpEnabled)
        {
            return await SecondFactorStepAsync(info, user, BridgeOptions.WindowsMode, cancellationToken);
        }

        return await ConsentViewAsync(info, user, BridgeOptions.WindowsMode, cancellationToken);
    }
}
