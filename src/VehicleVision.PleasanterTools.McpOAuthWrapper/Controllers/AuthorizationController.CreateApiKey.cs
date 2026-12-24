using Microsoft.AspNetCore.Mvc;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Controllers;

// 規約 7 の特例 2(b)（#221）。ログイン再利用モードで API キーが未発行の利用者が、確認画面で明示して実行したときだけ、
// 本体の createapikey を利用者の Cookie で呼ぶ。DB へは書かない。応答の本文（キーを含む）は読まずに破棄し、
// 成否は Users の読み直しで確かめる。キー・Cookie・ログイン ID は、ログ・状態・監査・エラーへ出さない。
public sealed partial class AuthorizationController
{
    // 同一プロセス内の二重発行を防ぐ。同じ利用者の「読み直し → 呼び出し」を直列にする（複数台の間の排他はできない）。
    private static readonly SemaphoreSlim[] CreateKeyLocks = Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1, 1)).ToArray();

    // CheckSessionAsync が SessionLink で組み立てた Cookie と、信頼できるプロキシ経由の IP（このリクエストの間だけ保持する）。
    private string? _sessionCookie;
    private string? _sessionClientIp;

    // 一度だけ使える実行の票。利用者・テナントに結び付ける。
    private sealed record CreateKeyApproval(int TenantId, int UserId, string Nonce);

    private async Task<IActionResult> CreateKeyOfferAsync(AuthorizationInfo info, PleasanterUser user, CancellationToken cancellationToken)
    {
        // 拒否された利用者には、発行の機会も出さない。
        var verdict = await access.CheckAsync(user, cancellationToken);
        if (!verdict.IsAllowed)
        {
            logger.LogInformation("許可・拒否リストにより接続を拒否しました（地点 createkey、モード {Mode}、分類 {Reason}、UserId {UserId}）。",
                BridgeOptions.PleasanterSessionMode, verdict.Reason, user.UserId);
            return View("Consent", ViewFor(info, text["AccessDenied"].Value));
        }

        if (await contractIp.CheckAsync(user.UserId, HttpContext.Connection.RemoteIpAddress, "createkey", cancellationToken)
            != ContractIpVerdict.Allowed)
        {
            return View("Consent", ViewFor(info, text["AccessDenied"].Value));
        }

        var nonce = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        await state.CreateConsentAsync(nonce, cancellationToken);
        var ticket = Protect(new CreateKeyApproval(user.TenantId, user.UserId, nonce));
        return View("Consent", ViewFor(info) with
        {
            ActionUrl = CultureUrl("/account/consent"), LoginId = user.LoginId,
            CreateKeyTicket = ticket, CreateKeyActionUrl = CultureUrl("/account/createapikey"), PleasanterLoginUrl = null
        });
    }

    [HttpPost("/account/createapikey")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> CreateApiKey([FromForm] string? requestTicket, [FromForm] string? createTicket, [FromForm] string? decision,
        CancellationToken cancellationToken)
    {
        if (!options.UsesPleasanterSessionLogin || !options.PleasanterSession.AllowCreateApiKey)
        {
            return NotFound();
        }

        var info = Unprotect<AuthorizationInfo>(requestTicket);
        var approval = Unprotect<CreateKeyApproval>(createTicket);
        if (info is null || approval is null || approval.TenantId != options.TenantId)
        {
            return BadRequest();
        }

        // 票は一度だけ使える（二重送信・再利用では呼ばない）。
        if (!await state.ConsumeConsentAsync(approval.Nonce, cancellationToken))
        {
            return View("Consent", ViewFor(info, text["Expired"].Value));
        }

        if (decision != "create")
        {
            return Denied(info);
        }

        // 画面の表示後にログアウト・別人へ切り替えていないか。
        var (check, _) = await CheckSessionAsync(cancellationToken);
        if (check.Status != SessionCheck.Verified || check.UserId != approval.UserId || (check.TenantId is { } tenant && tenant != approval.TenantId))
        {
            logger.LogWarning("API キーの発行の確定時に Pleasanter のログイン状態が変わっていたため拒否しました（{Status}、{Reason}）。",
                check.Status, check.FailureReason);
            return View("Consent", ViewFor(info, text["SessionChanged"].Value));
        }

        var gate = CreateKeyLocks[approval.UserId & 63];
        await gate.WaitAsync(cancellationToken);
        try
        {
            return await CreateKeyLockedAsync(info, approval, cancellationToken);
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<IActionResult> CreateKeyLockedAsync(AuthorizationInfo info, CreateKeyApproval approval, CancellationToken cancellationToken)
    {
        // 呼ぶ直前に Users を読み直す。既にキーがあれば呼ばない（再発行になり、既存の接続が失効するため）。
        var user = await users.FindByIdAsync(approval.TenantId, approval.UserId, cancellationToken);
        if (user is null || !user.CanUseApi(options.DatabaseNow))
        {
            return View("Consent", ViewFor(info, text["SessionUnavailable"].Value));
        }

        var verdict = await access.CheckAsync(user, cancellationToken);
        if (!verdict.IsAllowed)
        {
            logger.LogInformation("許可・拒否リストにより接続を拒否しました（地点 createkey、モード {Mode}、分類 {Reason}、UserId {UserId}）。",
                BridgeOptions.PleasanterSessionMode, verdict.Reason, user.UserId);
            return View("Consent", ViewFor(info, text["AccessDenied"].Value));
        }

        // キーを発行する前に確かめる。
        if (await contractIp.CheckAsync(user.UserId, HttpContext.Connection.RemoteIpAddress, "createkey", cancellationToken)
            != ContractIpVerdict.Allowed)
        {
            return View("Consent", ViewFor(info, text["AccessDenied"].Value));
        }

        if (!string.IsNullOrWhiteSpace(user.ApiKey))
        {
            logger.LogInformation("API キーが既に発行されているため、createapikey を呼びません（UserId {UserId}）。", user.UserId);
            return await ConsentViewAsync(info, user, BridgeOptions.PleasanterSessionMode, cancellationToken);
        }

        // 監査: 誰の（数値の UserId）・いつ（ログの時刻）・どの方式で（createapikey）。キー・ログイン ID・Cookie は残さない。
        logger.LogInformation(AuditEvent, "監査: API キーの発行を要求しました（方式 createapikey、UserId {UserId}）。", user.UserId);
        var result = await creator.CreateAsync(_sessionCookie!, _sessionClientIp, cancellationToken);

        // 応答の成否ではなく Users で確かめる（本体は失敗も 2xx で返し得る。応答の本文は読んでいない）。
        var after = await users.FindByIdAsync(approval.TenantId, approval.UserId, cancellationToken);
        if (after is not null && after.CanUseApi(options.DatabaseNow) && !string.IsNullOrWhiteSpace(after.ApiKey))
        {
            logger.LogInformation("createapikey の結果を確認しました（応答 {Result}、キーあり、UserId {UserId}）。", result, user.UserId);
            return await ConsentViewAsync(info, after, BridgeOptions.PleasanterSessionMode, cancellationToken);
        }

        logger.LogWarning("createapikey でキーを確認できません（応答 {Result}、UserId {UserId}）。API の有効化・テナントと利用者の API 禁止・IP 制限・接続先を確認してください。",
            result, user.UserId);
        var message = result switch
        {
            ApiKeyCreation.NotLoggedIn => text["Expired"].Value,
            ApiKeyCreation.Forbidden => text["CreateKeyForbidden"].Value,
            ApiKeyCreation.Failed => text["CreateKeyFailed"].Value,
            _ => text["CreateKeyNotIssued"].Value
        };
        return View("Consent", ViewFor(info, message));
    }

    private static readonly EventId AuditEvent = new(2210, "ApiKeyCreationAudit");
}
