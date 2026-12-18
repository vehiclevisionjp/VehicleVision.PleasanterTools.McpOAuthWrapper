using System.Data.Common;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

/// <summary>1 件の発行の結果の種類（McpServer と同じ 7 種類、#388）。</summary>
public enum IssueOutcome
{
    /// <summary>発行した（ApiKey と UpdatedTime を書いた）。</summary>
    Issued,

    /// <summary>確認だけ。発行できる状態（何も書かない）。</summary>
    WouldIssue,

    /// <summary>すでにキーがある。何も書かない（既存のキーは上書きしない）。</summary>
    AlreadyIssued,

    /// <summary>対象の行がない。</summary>
    NotFound,

    /// <summary>キーは空のままだが、書けなかった（再試行しても同じ値は使わない）。</summary>
    NotWritten,

    /// <summary>証左を残せなかったので、発行しなかった。</summary>
    EvidenceFailed,

    /// <summary>DB へ接続できない・実行できない（例外の型名だけを Reason に持つ）。</summary>
    DatabaseError
}

/// <summary>発行の要求。キーの値は入れない。</summary>
/// <param name="Route">経路（admin_tool、login_windows、login_ldap、login_local、login_idp_oidc、login_idp_saml）。</param>
/// <param name="Actor">実行者（管理者の識別、または本人の self:{TenantId}/{UserId}）。</param>
/// <param name="RunId">1 回の実行を束ねる ID。省略すると 1 件ごとに採番する。</param>
/// <param name="CorrelationId">経路側の関連 ID（認可要求のハッシュの先頭など）。</param>
public sealed record IssueRequest(int TenantId, int UserId, string Route, string Actor, bool DryRun = false,
    string? LoginId = null, string? RunId = null, string? CorrelationId = null);

/// <summary>1 件の発行の結果。キーの値は持たない（不可逆のフィンガープリントだけ）。</summary>
public sealed record IssueOneResult(IssueOutcome Outcome, string RunId, string? Fingerprint = null, string? Reason = null);

/// <summary>
/// 1 件の発行。一括発行ツール（特例 2(a)）とラッパーのログイン中の自動発行（特例 2(c)）が共有する唯一の手順で、McpServer と同じ順に進める。
/// 1) キーが空かを読む（空でなければ結果の行を書いて終える）。2) 未使用のキーを作る（同じ値の有無を UPDATE の外で確かめる）。
/// 3) 証左へ attempt を書く（書けなければ DB を触らない）。4) 条件付き UPDATE。5) 結果の行を書く。
/// 0 行だったときは読み直し、キーが空のままなら NotWritten、行がなければ NotFound、キーがあれば AlreadyIssued。
/// キーは生成した直後にストアへ渡すだけで、戻り値・証左・例外に含めない。
/// </summary>
public sealed class ApiKeyIssueCore(IApiKeyStore store, EvidenceLog evidence, byte[] fingerprintSecret, string target, string toolVersion,
    TimeProvider? clock = null)
{
    private const int KeyAttempts = 3;
    private readonly string host = Environment.MachineName;
    private readonly TimeProvider time = clock ?? TimeProvider.System;

    public EvidenceLog Evidence => evidence;

    public async Task<IssueOneResult> IssueAsync(IssueRequest request, CancellationToken cancellationToken = default)
    {
        if (request.TenantId <= 0 || request.UserId <= 0 || string.IsNullOrWhiteSpace(request.Route) || string.IsNullOrWhiteSpace(request.Actor))
        {
            throw new ArgumentException("TenantId, UserId, Route and Actor are required.", nameof(request));
        }

        var runId = request.RunId ?? Guid.NewGuid().ToString("N");
        string? fingerprint = null;
        try
        {
            var state = await store.ProbeAsync(request.TenantId, request.UserId, cancellationToken);
            if (state != KeyState.Empty)
            {
                var outcome = state == KeyState.NotFound ? IssueOutcome.NotFound : IssueOutcome.AlreadyIssued;
                return await RecordAsync(request, runId, outcome, "none", state == KeyState.NotFound ? "absent" : "present", null, null, 0, null,
                    cancellationToken);
            }

            if (request.DryRun)
            {
                return await RecordAsync(request, runId, IssueOutcome.WouldIssue, "dry_run", "empty", null, null, 0, null, cancellationToken);
            }

            var apiKey = await NewUnusedKeyAsync(cancellationToken);
            fingerprint = KeyFingerprint.Compute(fingerprintSecret, apiKey);
            if (!await evidence.TryAppendAsync(Entry(request, runId, "attempt", "issue", "empty", "empty", fingerprint, 0, "intent"), cancellationToken))
            {
                return new IssueOneResult(IssueOutcome.EvidenceFailed, runId, fingerprint, "evidence_unavailable");
            }

            // 実行中の 1 件は途中で打ち切らず、結果を確定させる。
            var rows = await store.TrySetAsync(request.TenantId, request.UserId, apiKey, CancellationToken.None);
            if (rows == 1)
            {
                return await RecordAsync(request, runId, IssueOutcome.Issued, "issue", "empty", "present", fingerprint, 1, null, CancellationToken.None);
            }

            // 0 行: 同時にほかの経路が書いた・対象が消えた・書けなかった、のいずれか。この手順は書いていない。
            var after = await store.ProbeAsync(request.TenantId, request.UserId, CancellationToken.None);
            var result = after switch
            {
                KeyState.Empty => IssueOutcome.NotWritten,
                KeyState.NotFound => IssueOutcome.NotFound,
                _ => IssueOutcome.AlreadyIssued
            };
            return await RecordAsync(request, runId, result, "issue", "empty", after == KeyState.Present ? "present" : "empty", fingerprint, 0,
                "no_row_updated", CancellationToken.None);
        }
        catch (Exception e) when (e is DbException or TimeoutException)
        {
            // 例外の本文には接続先が入りうるため、型名だけを残す。
            var reason = e.GetType().Name;
            await evidence.TryAppendAsync(Entry(request, runId, "error", "issue", "unknown", "unknown", fingerprint, 0, reason, IssueOutcome.DatabaseError),
                CancellationToken.None);
            return new IssueOneResult(IssueOutcome.DatabaseError, runId, fingerprint, reason);
        }
    }

    /// <summary>証左の 1 行の共通の項目（McpServer と同じ順）。実行の区切りなど、1 件の発行以外の行にも使う。</summary>
    public List<KeyValuePair<string, object?>> CommonFields(string runId, string phase, string mode, string route, string actor,
        string? correlationId) =>
    [
        new("time", EvidenceLog.Time(time.GetUtcNow())),
        new("runId", runId),
        new("phase", phase),
        new("mode", mode),
        new("route", route),
        new("actor", actor),
        new("correlationId", correlationId),
        new("host", host),
        new("toolVersion", toolVersion),
        new("target", target)
    ];

    private async Task<string> NewUnusedKeyAsync(CancellationToken cancellationToken)
    {
        // 同じ値を持つ利用者がいると本体は認証しない。乱数の衝突は事実上起きないが、確かめて外す。
        for (var attempt = 0; attempt < KeyAttempts; attempt++)
        {
            var apiKey = ApiKeyGenerator.Create();
            if (!await store.KeyExistsAsync(apiKey, cancellationToken))
            {
                return apiKey;
            }
        }

        throw new InvalidOperationException("An unused API key could not be created.");
    }

    private async Task<IssueOneResult> RecordAsync(IssueRequest request, string runId, IssueOutcome outcome, string mode, string before, string? after,
        string? fingerprint, int rows, string? reason, CancellationToken cancellationToken)
    {
        if (await evidence.TryAppendAsync(Entry(request, runId, "result", mode, before, after ?? before, fingerprint, rows, reason, outcome),
            cancellationToken))
        {
            return new IssueOneResult(outcome, runId, fingerprint, reason);
        }

        // 発行は済んでいて戻せないため、結果は隠さず、証左が欠けたことを理由に載せる。
        return outcome == IssueOutcome.Issued
            ? new IssueOneResult(IssueOutcome.Issued, runId, fingerprint, "evidence_unavailable_after_issue")
            : new IssueOneResult(IssueOutcome.EvidenceFailed, runId, fingerprint, "evidence_unavailable");
    }

    private List<KeyValuePair<string, object?>> Entry(IssueRequest request, string runId, string phase, string mode, string before, string after,
        string? fingerprint, int rows, string? reason, IssueOutcome? outcome = null)
    {
        var fields = CommonFields(runId, phase, request.DryRun ? "dry_run" : mode, request.Route, request.Actor, request.CorrelationId);
        fields.AddRange(
        [
            new("tenantId", request.TenantId),
            new("userId", request.UserId),
            new("loginId", request.LoginId),
            new("before", before),
            new("after", after),
            new("fingerprint", fingerprint),
            new("columns", rows > 0 ? new[] { "ApiKey", "UpdatedTime" } : Array.Empty<string>()),
            new("rows", rows),
            new("outcome", outcome?.ToString()),
            new("reason", reason)
        ]);
        return fields;
    }
}
