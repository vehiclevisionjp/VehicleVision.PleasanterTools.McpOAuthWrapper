using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer;

/// <summary>実行の結果。利用者 ID だけを持ち、キーの値は持たない。</summary>
public sealed record IssueResult(
    IReadOnlyList<int> Issued,
    IReadOnlyList<int> Skipped,
    IReadOnlyList<int> Failed,
    int NotProcessed,
    bool Interrupted);

/// <summary>
/// 対象の利用者へ、1 件ずつキーを発行する。更新は「ApiKey が空の行だけ」の条件付きで、繰り返しても安全。
/// 1 件ごとの発行（生成・条件付き UPDATE・監査）は、ラッパーのログイン中の自動発行と共有する発行の中核（ApiKeyIssueCore）に任せる。
/// 1 件ごとに監査へ書き、書けなくなったら止める。キーは作った直後にストアへ渡すだけで、どこにも残さない。
/// </summary>
public static class IssueRunner
{
    public static async Task<IssueResult> RunAsync(IssuePlan plan, IApiKeyStore store, AuditLog audit,
        CancellationToken cancellationToken, byte[]? fingerprintSecret = null)
    {
        var issued = new List<int>();
        var skipped = new List<int>();
        var failed = new List<int>();
        var interrupted = false;
        var evidence = new IssueEvidence(FingerprintSecret: fingerprintSecret);
        foreach (var userId in plan.TargetUserIds)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                interrupted = true;
                break;
            }

            var result = await ApiKeyIssueCore.IssueOneAsync(store, audit, plan.TenantId, userId, evidence);
            switch (result.Outcome)
            {
                case IssueOutcome.Issued:
                    issued.Add(userId);
                    break;
                case IssueOutcome.Skipped:
                    skipped.Add(userId);
                    break;
                default:
                    failed.Add(userId);
                    break;
            }
        }

        var done = issued.Count + skipped.Count + failed.Count;
        return new IssueResult(issued, skipped, failed, plan.TargetUserIds.Count - done, interrupted);
    }
}
