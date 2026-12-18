namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

/// <summary>1 件の発行の結果。</summary>
public enum IssueOutcome
{
    /// <summary>キーが空だったので発行した。</summary>
    Issued,

    /// <summary>すでにキーがある（または行がない）ので、何もしなかった。</summary>
    Skipped,

    /// <summary>DB の操作が失敗した（例外の型名だけを持つ）。</summary>
    Failed
}

/// <summary>1 件の発行の結果。キーの値は持たない。</summary>
public sealed record IssueOneResult(IssueOutcome Outcome, string? ErrorType = null);

/// <summary>1 件の発行の証左の付け方。</summary>
/// <param name="FingerprintSecret">指定すると、発行したキーの HMAC フィンガープリント（keyFingerprint）を証左へ残す。</param>
/// <param name="WriteAttempt">true なら、DB を更新する前に attempt を証左へ書く（書けなければ更新しない）。</param>
/// <param name="Context">証左の各行へ足す項目（経路など。秘密を入れない）。</param>
public sealed record IssueEvidence(
    byte[]? FingerprintSecret = null,
    bool WriteAttempt = false,
    IReadOnlyList<KeyValuePair<string, object?>>? Context = null)
{
    public static IssueEvidence Default { get; } = new();
}

/// <summary>
/// 1 件の発行（キーの生成 → 条件付き UPDATE → 証左）。一括発行ツールとラッパーのログイン中の自動発行が共有する唯一の手順。
/// キーは生成した直後にストアへ渡すだけで、戻り値・証左・例外に含めない。
/// </summary>
public static class ApiKeyIssueCore
{
    public static async Task<IssueOneResult> IssueOneAsync(IApiKeyStore store, AuditLog audit, int tenantId, int userId,
        IssueEvidence? evidence = null)
    {
        evidence ??= IssueEvidence.Default;
        if (evidence.WriteAttempt)
        {
            audit.Write("attempt", Fields(tenantId, userId, evidence.Context));
        }

        var apiKey = ApiKeyGenerator.Create();
        try
        {
            // 実行中の 1 件は途中で打ち切らず、結果を確定させる。
            var updated = await store.TrySetAsync(tenantId, userId, apiKey, CancellationToken.None);
            if (updated)
            {
                var fields = Fields(tenantId, userId, evidence.Context);
                if (evidence.FingerprintSecret is { } secret)
                {
                    fields.Add(new("keyFingerprint", KeyFingerprint.Compute(secret, apiKey)));
                }

                audit.Write("issued", fields);
                return new IssueOneResult(IssueOutcome.Issued);
            }

            var skipped = Fields(tenantId, userId, evidence.Context);
            skipped.Add(new("reason", "already-has-key-or-not-found"));
            audit.Write("skipped", skipped);
            return new IssueOneResult(IssueOutcome.Skipped);
        }
        catch (AuditWriteException)
        {
            throw;
        }
        catch (Exception e)
        {
            // 例外の Message は出さない（接続文字列が混ざりうる）。型名だけを残す。
            var errorType = e.GetType().Name;
            var failed = Fields(tenantId, userId, evidence.Context);
            failed.Add(new("errorType", errorType));
            audit.Write("failed", failed);
            return new IssueOneResult(IssueOutcome.Failed, errorType);
        }
    }

    private static List<KeyValuePair<string, object?>> Fields(int tenantId, int userId,
        IReadOnlyList<KeyValuePair<string, object?>>? context)
    {
        var fields = new List<KeyValuePair<string, object?>> { new("tenantId", tenantId), new("userId", userId) };
        if (context is not null)
        {
            fields.AddRange(context);
        }

        return fields;
    }
}
