using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>API の利用の禁止（利用者の UserSettings の DisableApi、テナントの DisableApi）。</summary>
public sealed record ApiPermission(bool UserDisabled, bool TenantDisabled)
{
    public bool Allowed => !UserDisabled && !TenantDisabled;
}

public interface IApiPermissionStore
{
    // 利用者またはテナントの行がなければ null（発行しない）。
    Task<ApiPermission?> FindAsync(int tenantId, int userId, CancellationToken cancellationToken);
}

// SELECT だけを実行する（読み取り専用の UserConnectionString）。書き込みは発行の中核（ApiKeyIssuance）にだけある。
public sealed class PleasanterApiPermissionStore(IPleasanterConnectionFactory factory, RdsOptions options) : IApiPermissionStore
{
    public async Task<ApiPermission?> FindAsync(int tenantId, int userId, CancellationToken cancellationToken)
    {
        string Quote(string identifier) => options.Dbms.ToLowerInvariant() switch
        {
            "sqlserver" => $"[{identifier}]",
            "mysql" => $"`{identifier}`",
            _ => $"\"{identifier}\""
        };
        await using var connection = factory.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT u.{Quote("UserSettings")}, t.{Quote("TenantId")}, t.{Quote("DisableApi")} FROM {Quote("Users")} u "
            + $"LEFT JOIN {Quote("Tenants")} t ON t.{Quote("TenantId")} = u.{Quote("TenantId")} "
            + $"WHERE u.{Quote("TenantId")} = @tenant AND u.{Quote("UserId")} = @user";
        command.CommandTimeout = options.SqlCommandTimeOut;
        var tenant = command.CreateParameter(); tenant.ParameterName = "@tenant"; tenant.Value = tenantId;
        var user = command.CreateParameter(); user.ParameterName = "@user"; user.Value = userId;
        command.Parameters.Add(tenant); command.Parameters.Add(user);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken) || reader.IsDBNull(1))
        {
            return null;
        }

        var settings = reader.IsDBNull(0) ? null : reader.GetString(0);
        var tenantDisabled = !reader.IsDBNull(2) && Convert.ToBoolean(reader.GetValue(2));
        return new ApiPermission(PasswordCredential.IsApiDisabled(settings), tenantDisabled);
    }
}

public enum AutoIssueStatus
{
    // 発行した。
    Issued,
    // 発行の前に、ほかの経路（別のログイン・別の台・利用者自身）でキーができていた。
    AlreadyIssued,
    // 許可・拒否リストで拒否された。
    Denied,
    // 発行の条件を満たさない（利用者の状態・API の禁止・行がない）。
    Refused,
    // DB・証左の失敗。
    Failed
}

public sealed record AutoIssueResult(AutoIssueStatus Status, PleasanterUser? User = null)
{
    public bool HasKey => Status is AutoIssueStatus.Issued or AutoIssueStatus.AlreadyIssued;
}

/// <summary>
/// ログイン中の API キーの自動発行（規約 7 の特例 2(c)、#388）。本人確認・2 段階目・許可の判定が済んだ本人のキーが空のときだけ、
/// 発行の中核（一括発行ツールと共有する条件付き UPDATE 1 文）で発行する。
/// 先に証左へ attempt を書き、書けなければ発行しない。キーは中核の中で作ってそのまま DB へ渡し、ここでは扱わない
/// （証左には HMAC のフィンガープリントだけを残す）。発行のあとは DB を読み直し、本体と同じ Users の行を正とする。
/// </summary>
public sealed class LoginApiKeyIssuer(BridgeOptions options, IPleasanterUserStore users, IAccessGate access,
    IApiPermissionStore permissions, IApiKeyStore store, ILogger<LoginApiKeyIssuer> logger, TimeProvider? clock = null)
{
    // 証左のファイルは書き込みを共有しない開き方のため、同じプロセスの中の発行を 1 件ずつにする。
    // 台をまたぐ重複は、条件付き UPDATE（キーが空のときだけ）で防ぐ。
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly EventId AuditEvent = new(2211, "ApiKeyAutoIssueAudit");

    public async Task<AutoIssueResult> IssueAsync(PleasanterUser user, string route, string provider, CancellationToken cancellationToken)
    {
        await Gate.WaitAsync(cancellationToken);
        try
        {
            return await IssueCoreAsync(user, route, provider, cancellationToken);
        }
        finally
        {
            Gate.Release();
        }
    }

    private async Task<AutoIssueResult> IssueCoreAsync(PleasanterUser user, string route, string provider, CancellationToken cancellationToken)
    {
        // 判定の直前に読み直す（ログインの確認から変わった状態も確かめる）。
        var current = await users.FindByIdAsync(user.TenantId, user.UserId, cancellationToken);
        if (current is null || current.TenantId != options.TenantId || !current.CanUseApi(options.DatabaseNow))
        {
            return Log(user, route, AutoIssueStatus.Refused, "user-unavailable");
        }

        if (!string.IsNullOrWhiteSpace(current.ApiKey))
        {
            return Log(current, route, AutoIssueStatus.AlreadyIssued, "already-has-key");
        }

        var verdict = await access.CheckAsync(current, cancellationToken);
        if (!verdict.IsAllowed)
        {
            return Log(current, route, AutoIssueStatus.Denied, "access-denied");
        }

        var permission = await permissions.FindAsync(current.TenantId, current.UserId, cancellationToken);
        if (permission is null || !permission.Allowed)
        {
            return Log(current, route, AutoIssueStatus.Refused, permission is null ? "not-found" : "api-disabled");
        }

        var auto = options.AutoIssueApiKey;
        var context = new List<KeyValuePair<string, object?>> { new("route", route) };
        if (!string.IsNullOrEmpty(provider))
        {
            context.Add(new("provider", provider));
        }

        IssueOneResult result;
        try
        {
            using var evidence = AuditLog.Open(auto.EvidenceLogPath, $"wrapper@{Environment.MachineName}", clock ?? TimeProvider.System,
                AuditLog.LoginAutoIssueMethod);
            result = await ApiKeyIssueCore.IssueOneAsync(store, evidence, current.TenantId, current.UserId,
                new IssueEvidence(KeyFingerprint.ParseSecret(auto.HmacSecretHex), WriteAttempt: true, Context: context));
        }
        catch (AuditWriteException)
        {
            // 証左を書けない。attempt を書けなかったなら DB は触っていない。
            logger.LogError(AuditEvent, "監査: API キーの自動発行の証左を書けないため、発行していません（経路 {Route}、UserId {UserId}）。",
                route, current.UserId);
            return new AutoIssueResult(AutoIssueStatus.Failed);
        }

        if (result.Outcome == IssueOutcome.Failed)
        {
            logger.LogError(AuditEvent, "監査: API キーの自動発行に失敗しました（経路 {Route}、UserId {UserId}、{ErrorType}）。",
                route, current.UserId, result.ErrorType);
            return new AutoIssueResult(AutoIssueStatus.Failed);
        }

        // 本体と同じ Users の行を正とする（別の経路で先に発行された場合は、そのキーを使う）。
        var after = await users.FindByIdAsync(current.TenantId, current.UserId, cancellationToken);
        if (after is null || !after.CanUseApi(options.DatabaseNow) || string.IsNullOrWhiteSpace(after.ApiKey))
        {
            return Log(current, route, AutoIssueStatus.Failed, "not-confirmed");
        }

        return Log(after, route, result.Outcome == IssueOutcome.Issued ? AutoIssueStatus.Issued : AutoIssueStatus.AlreadyIssued,
            result.Outcome == IssueOutcome.Issued ? "issued" : "already-has-key");
    }

    // 監査: 誰の（数値の UserId）・いつ（ログの時刻）・どの方式で（経路）。キー・ログイン ID・秘密は残さない。
    private AutoIssueResult Log(PleasanterUser user, string route, AutoIssueStatus status, string reason)
    {
        logger.LogInformation(AuditEvent, "監査: API キーの自動発行（経路 {Route}、UserId {UserId}、結果 {Status}、分類 {Reason}）。",
            route, user.UserId, status, reason);
        return new AutoIssueResult(status, status is AutoIssueStatus.Issued or AutoIssueStatus.AlreadyIssued ? user : null);
    }
}
