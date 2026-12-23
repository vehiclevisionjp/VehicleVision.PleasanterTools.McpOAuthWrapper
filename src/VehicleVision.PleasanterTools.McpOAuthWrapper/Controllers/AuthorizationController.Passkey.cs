using System.Data.Common;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

// パスキーログインモード（#421）。Pleasanter に登録済みのパスキーで本人を確認する。
// 検証は共通部品 Core.Passkey。利用者の状態と試行制限はここで確かめる。2 段階目は本体と同じく求めない（利用者の確認 UV が必須）。
// 本体の DB へは書かない。資格情報 ID・公開鍵・チャレンジ・署名はログへ出さない。
public sealed partial class AuthorizationController
{
    [HttpPost("/account/passkey/start")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> PasskeyStart([FromForm] string? requestTicket, [FromForm] string? decision, CancellationToken cancellationToken)
    {
        if (!options.UsesPasskeyLogin || passkey is null)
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

        // チャレンジは、この認可要求と 1 回分の鍵に結び付ける。
        var key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var request = await passkey.BeginAsync(key, cancellationToken);
        return View("Consent", ViewFor(info) with
        {
            PasskeyOptions = request,
            PasskeyTicket = Protect(new PasskeyChallengeTicket(key, options.TenantId, Hash(info.AuthorizationUrl))),
            PasskeyActionUrl = CultureUrl("/account/passkey")
        });
    }

    [HttpPost("/account/passkey")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> PasskeyLogin([FromForm] string? requestTicket, [FromForm] string? passkeyTicket,
        [FromForm] string? decision, CancellationToken cancellationToken)
    {
        if (!options.UsesPasskeyLogin || passkey is null || contractIp is null)
        {
            return NotFound();
        }

        // 応答はアクションの引数にしない（Trace のログに引数の値が残るため、フォームから直接読む）。
        var assertion = (await Request.ReadFormAsync(cancellationToken))["assertion"].ToString();
        var info = Unprotect<AuthorizationInfo>(requestTicket);
        if (info is null)
        {
            return BadRequest();
        }

        if (decision == "deny")
        {
            return Denied(info);
        }

        var ticket = Unprotect<PasskeyChallengeTicket>(passkeyTicket);
        if (ticket is null || ticket.TenantId != options.TenantId || ticket.RequestHash != Hash(info.AuthorizationUrl))
        {
            return BadRequest();
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var lease = await guard.TryAcquireAsync([new($"passkey-ip:{ip}", options.PasskeyLogin.MaxAttemptsPerIp)], cancellationToken);
        if (lease is null)
        {
            logger.LogWarning("パスキーログインの試行回数が上限に達しました（接続元 {Ip}）。", ip);
            return View("Consent", ViewFor(info, text["PasskeyLimited"].Value));
        }

        PleasanterUser? user;
        var ipAllowed = false;
        try
        {
            var result = await passkey.CompleteAsync(ticket.Key, assertion, cancellationToken);
            if (!result.Succeeded)
            {
                logger.LogInformation("パスキーログインに失敗しました（分類 {Reason}、接続元 {Ip}）。", result.Status, ip);
                return View("Consent", ViewFor(info, text["PasskeyFailed"].Value));
            }

            user = await users.FindByIdAsync(options.TenantId, result.UserId, cancellationToken);
            // 本体の利用者の状態（テナント・無効・ロックアウト・期限）を確かめる。通った本人だけ、接続元をテナントの許可 IP に照らす。
            if (user is not null && user.CanUseApi(options.DatabaseNow))
            {
                // 接続元は、信頼するプロキシの設定を反映した RemoteIpAddress。
                ipAllowed = await contractIp.IsAllowedAsync(user.UserId, HttpContext.Connection.RemoteIpAddress, cancellationToken);
            }
            else
            {
                user = null;
            }
        }
        catch (DbException ex)
        {
            // 例外の本文は出さない。Passkeys の表が無い版や、接続の権限不足が主な原因。利用者の誤りではないので数え戻す。
            await lease.ReleaseAsync(cancellationToken);
            logger.LogError("パスキーを確認できません（{Type}）。Passkeys と Tenants の表、PasskeyConnectionString の権限（除外する組織・グループを指定した場合は、その表の権限も）を確認してください。", ex.GetType().Name);
            return View("Consent", ViewFor(info, text["PasskeyUnavailable"].Value));
        }

        if (user is null)
        {
            logger.LogInformation("パスキーは確認できましたが、利用できない利用者です（接続元 {Ip}）。", ip);
            return View("Consent", ViewFor(info, text["PasskeyFailed"].Value));
        }

        if (!ipAllowed)
        {
            // 画面には理由を出さない。試行回数は数えたままにする。
            logger.LogInformation("パスキーは確認できましたが、テナントの許可 IP アドレスの外です（UserId {UserId}、接続元 {Ip}）。", user.UserId, ip);
            return View("Consent", ViewFor(info, text["PasskeyFailed"].Value));
        }

        await lease.ReleaseAsync(cancellationToken);
        // 自動発行（特例 2(c)）の経路にパスキーは含めない。
        if (string.IsNullOrWhiteSpace(user.ApiKey))
        {
            logger.LogInformation("パスキーログインを確認しましたが、API キーが未発行です（UserId {UserId}）。", user.UserId);
            return View("Consent", ViewFor(info, text["MissingKeyPasskey"].Value));
        }

        logger.LogInformation("パスキーログインを確認しました（UserId {UserId}）。", user.UserId);
        return await ConsentViewAsync(info, user, BridgeOptions.PasskeyMode, cancellationToken);
    }

    private sealed record PasskeyChallengeTicket(string Key, int TenantId, string RequestHash);
}
