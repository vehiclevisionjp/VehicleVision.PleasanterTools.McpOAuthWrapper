namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer;

/// <summary>実行の結果。利用者 ID だけを持ち、キーの値は持たない。</summary>
/// <param name="EvidenceStopped">証左を書けなくなって止めたか。</param>
public sealed record IssueResult(
    IReadOnlyList<int> Issued,
    IReadOnlyList<int> Skipped,
    IReadOnlyList<int> Failed,
    int NotProcessed,
    bool Interrupted,
    bool EvidenceStopped = false);

/// <summary>
/// 対象の利用者へ、1 件ずつキーを発行する。1 件ごとの発行（キーが空かの確認・未使用のキーの生成・証左の attempt・条件付き UPDATE・結果の行）は、
/// ラッパーのログイン中の自動発行と共有する発行の中核（ApiKeyIssueCore）に任せる。繰り返しても安全（キーが空の行だけを更新する）。
/// 証左を書けなくなったら止める。キーは中核の中で作って DB へ渡すだけで、どこにも残さない。
/// </summary>
public static class IssueRunner
{
    public const string Route = "admin_tool";

    public static async Task<IssueResult> RunAsync(IssuePlan plan, ApiKeyIssueCore core, string runId, string actor,
        CancellationToken cancellationToken)
    {
        var issued = new List<int>();
        var skipped = new List<int>();
        var failed = new List<int>();
        var interrupted = false;
        var evidenceStopped = false;
        foreach (var userId in plan.TargetUserIds)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                interrupted = true;
                break;
            }

            IssueOneResult result;
            try
            {
                result = await core.IssueAsync(new IssueRequest(plan.TenantId, userId, Route, actor, RunId: runId), cancellationToken);
            }
            catch (OperationCanceledException)
            {
                interrupted = true;
                break;
            }
            catch (Exception e)
            {
                // 例外の文言には接続先などが入りうるため、型名だけを残す。
                failed.Add(userId);
                var row = core.CommonFields(runId, "run", "issue", Route, actor, null);
                row.AddRange([new("event", "failed"), new("tenantId", plan.TenantId), new("userId", userId), new("errorType", e.GetType().Name)]);
                if (!await core.Evidence.TryAppendAsync(row, CancellationToken.None))
                {
                    evidenceStopped = true;
                    break;
                }

                continue;
            }

            switch (result.Outcome)
            {
                case IssueOutcome.Issued:
                    issued.Add(userId);
                    break;
                case IssueOutcome.AlreadyIssued or IssueOutcome.NotFound:
                    skipped.Add(userId);
                    break;
                default:
                    failed.Add(userId);
                    break;
            }

            if (result.Outcome == IssueOutcome.EvidenceFailed || result.Reason == "evidence_unavailable_after_issue")
            {
                evidenceStopped = true;
                break;
            }
        }

        var done = issued.Count + skipped.Count + failed.Count;
        return new IssueResult(issued, skipped, failed, plan.TargetUserIds.Count - done, interrupted, evidenceStopped);
    }
}
