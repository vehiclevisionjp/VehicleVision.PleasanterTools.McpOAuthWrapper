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
/// 1 件ごとに監査へ書き、書けなくなったら止める。キーは作った直後にストアへ渡すだけで、どこにも残さない。
/// </summary>
public static class IssueRunner
{
    public static async Task<IssueResult> RunAsync(IssuePlan plan, IApiKeyStore store, AuditLog audit,
        CancellationToken cancellationToken)
    {
        var issued = new List<int>();
        var skipped = new List<int>();
        var failed = new List<int>();
        var interrupted = false;
        foreach (var userId in plan.TargetUserIds)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                interrupted = true;
                break;
            }

            var apiKey = ApiKeyGenerator.Create();
            try
            {
                // 実行中の 1 件は途中で打ち切らず、結果を確定させる。
                var updated = await store.TrySetAsync(plan.TenantId, userId, apiKey, CancellationToken.None);
                if (updated)
                {
                    issued.Add(userId);
                    audit.Write("issued", Fields(plan.TenantId, userId));
                }
                else
                {
                    skipped.Add(userId);
                    audit.Write("skipped", Fields(plan.TenantId, userId, ("reason", "already-has-key-or-not-found")));
                }
            }
            catch (AuditWriteException)
            {
                throw;
            }
            catch (Exception e)
            {
                // 例外の Message は出さない（接続文字列が混ざりうる）。型名だけを残す。
                failed.Add(userId);
                audit.Write("failed", Fields(plan.TenantId, userId, ("errorType", e.GetType().Name)));
            }
        }

        var done = issued.Count + skipped.Count + failed.Count;
        return new IssueResult(issued, skipped, failed, plan.TargetUserIds.Count - done, interrupted);
    }

    private static IEnumerable<KeyValuePair<string, object?>> Fields(int tenantId, int userId,
        params (string Name, object? Value)[] extra)
    {
        yield return new("tenantId", tenantId);
        yield return new("userId", userId);
        foreach (var (name, value) in extra)
        {
            yield return new(name, value);
        }
    }
}
