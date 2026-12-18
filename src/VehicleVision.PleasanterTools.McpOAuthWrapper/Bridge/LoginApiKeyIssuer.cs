using System.Data.Common;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public interface IApiAccessStore
{
    // 利用者の行がなければ null。テナントの行がないときは TenantFound = false（発行しない）。
    Task<ApiAccessFacts?> FindAsync(int tenantId, int userId, CancellationToken cancellationToken);
}

// SELECT だけを実行する（読み取り専用の UserConnectionString）。書き込みは発行の中核（ApiKeyIssuance）にだけある。
public sealed class PleasanterApiAccessStore(IPleasanterConnectionFactory factory, RdsOptions options) : IApiAccessStore
{
    public async Task<ApiAccessFacts?> FindAsync(int tenantId, int userId, CancellationToken cancellationToken)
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
        command.CommandText = $"SELECT u.{Quote("Disabled")}, u.{Quote("Lockout")}, u.{Quote("AllowApi")}, u.{Quote("UserSettings")}, "
            + $"u.{Quote("TimeZone")}, t.{Quote("TenantId")}, t.{Quote("DisableApi")}, t.{Quote("ContractSettings")}, t.{Quote("ContractDeadline")} "
            + $"FROM {Quote("Users")} u LEFT JOIN {Quote("Tenants")} t ON t.{Quote("TenantId")} = u.{Quote("TenantId")} "
            + $"WHERE u.{Quote("TenantId")} = @tenant AND u.{Quote("UserId")} = @user";
        command.CommandTimeout = options.SqlCommandTimeOut;
        AddParameter(command, "@tenant", tenantId);
        AddParameter(command, "@user", userId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new ApiAccessFacts(
            Flag(reader, 0),
            Flag(reader, 1),
            Flag(reader, 2),
            Text(reader, 3),
            Text(reader, 4),
            !reader.IsDBNull(5),
            Flag(reader, 6),
            Text(reader, 7),
            reader.IsDBNull(8) ? null : Convert.ToDateTime(reader.GetValue(8), System.Globalization.CultureInfo.InvariantCulture));
    }

    private static void AddParameter(DbCommand command, string name, int value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }

    private static bool Flag(DbDataReader reader, int ordinal) => !reader.IsDBNull(ordinal) && Convert.ToBoolean(reader.GetValue(ordinal));

    private static string? Text(DbDataReader reader, int ordinal) => reader.IsDBNull(ordinal) ? null : reader.GetValue(ordinal).ToString();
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
    // DB・証左の失敗、書けなかった。
    Failed
}

public sealed record AutoIssueResult(AutoIssueStatus Status, PleasanterUser? User = null)
{
    public bool HasKey => Status is AutoIssueStatus.Issued or AutoIssueStatus.AlreadyIssued;
}

/// <summary>
/// ログイン中の API キーの自動発行（規約 7 の特例 2(c)、#388）。McpServer と同じ順に判定する:
/// 許可・拒否 → 利用者の有効性と API の可否（本体と同じ判定、<see cref="ApiAccessRule"/>）→ キーが空か → 発行。
/// 発行は一括発行ツールと共有する中核（<see cref="ApiKeyIssueCore"/>）だけが行い、先に証左へ attempt を書けなければ DB を触らない。
/// キーは中核の中で作ってそのまま DB へ渡し、ここでは扱わない。発行のあとは DB を読み直し、本体と同じ Users の行を正とする。
/// </summary>
public sealed class LoginApiKeyIssuer(BridgeOptions options, IPleasanterUserStore users, IAccessGate access,
    IApiAccessStore permissions, ApiKeyIssueCore core, ILogger<LoginApiKeyIssuer> logger, TimeProvider? clock = null)
{
    private static readonly EventId AuditEvent = new(2211, "ApiKeyAutoIssueAudit");

    /// <param name="route">証左の経路（login_windows・login_ldap・login_local・login_idp_oidc・login_idp_saml）。</param>
    /// <param name="provider">ログにだけ残す IdP の名前（証左には入れない）。</param>
    /// <param name="correlationId">認可要求と結び付ける値（認可クエリのハッシュの先頭）。</param>
    public async Task<AutoIssueResult> IssueAsync(PleasanterUser user, string route, string provider, string? correlationId,
        CancellationToken cancellationToken)
    {
        try
        {
            return await IssueCoreAsync(user, route, provider, correlationId, cancellationToken);
        }
        catch (Exception e) when (e is DbException or TimeoutException or InvalidOperationException)
        {
            // 例外の本文には接続先が入りうるため、型名だけを残す。
            logger.LogError(AuditEvent, "監査: API キーの自動発行に失敗しました（経路 {Route}、UserId {UserId}、{ErrorType}）。",
                route, user.UserId, e.GetType().Name);
            return new AutoIssueResult(AutoIssueStatus.Failed);
        }
    }

    private async Task<AutoIssueResult> IssueCoreAsync(PleasanterUser user, string route, string provider, string? correlationId,
        CancellationToken cancellationToken)
    {
        // 判定の直前に読み直す（ログインの確認から変わった状態も確かめる）。
        var current = await users.FindByIdAsync(user.TenantId, user.UserId, cancellationToken);
        if (current is null || current.TenantId != options.TenantId)
        {
            return Log(user, route, provider, AutoIssueStatus.Refused, "api_key_unissued_user_unavailable");
        }

        var verdict = await access.CheckAsync(current, cancellationToken);
        if (!verdict.IsAllowed)
        {
            return Log(current, route, provider, AutoIssueStatus.Denied, "api_key_unissued_access_denied");
        }

        // ログインの利用期限（ラッパー独自のログインの判定）と、本体が API キーの要求で使う判定の両方を通す。
        if (!current.CanUseApi(options.DatabaseNow))
        {
            return Log(current, route, provider, AutoIssueStatus.Refused, "api_key_unissued_user_unavailable");
        }

        var facts = await permissions.FindAsync(current.TenantId, current.UserId, cancellationToken);
        if (facts is null)
        {
            return Log(current, route, provider, AutoIssueStatus.Refused, "api_key_unissued_user_unavailable");
        }

        var rule = ApiAccessRule.Evaluate(facts, (clock ?? TimeProvider.System).GetUtcNow().UtcDateTime,
            TimeZoneInfo.FindSystemTimeZoneById(options.DatabaseTimeZoneId));
        if (rule != ApiAccessVerdict.Allowed)
        {
            return Log(current, route, provider, AutoIssueStatus.Refused, $"api_key_unissued_{Snake(rule.ToString())}");
        }

        if (!string.IsNullOrWhiteSpace(current.ApiKey))
        {
            return Log(current, route, provider, AutoIssueStatus.AlreadyIssued, "api_key_issue_alreadyissued");
        }

        var result = await core.IssueAsync(new IssueRequest(current.TenantId, current.UserId, route, $"self:{current.TenantId}/{current.UserId}",
            CorrelationId: correlationId), cancellationToken);
        var reason = $"api_key_issue_{result.Outcome.ToString().ToLowerInvariant()}";
        if (result.Outcome is not (IssueOutcome.Issued or IssueOutcome.AlreadyIssued))
        {
            return Log(current, route, provider, AutoIssueStatus.Failed, reason);
        }

        // 本体と同じ Users の行を正とする（別の経路で先に発行された場合は、そのキーを使う）。
        var after = await users.FindByIdAsync(current.TenantId, current.UserId, cancellationToken);
        if (after is null || after.TenantId != current.TenantId || string.IsNullOrWhiteSpace(after.ApiKey))
        {
            return Log(current, route, provider, AutoIssueStatus.Failed, "api_key_issue_not_visible");
        }

        return Log(after, route, provider, result.Outcome == IssueOutcome.Issued ? AutoIssueStatus.Issued : AutoIssueStatus.AlreadyIssued, reason);
    }

    private static string Snake(string name) =>
        string.Concat(name.Select((c, i) => char.IsUpper(c) && i > 0 ? "_" + char.ToLowerInvariant(c) : char.ToLowerInvariant(c).ToString()));

    // 監査: 誰の（数値の UserId）・いつ（ログの時刻）・どの方式で（経路）。キー・ログイン ID・秘密は残さない。
    private AutoIssueResult Log(PleasanterUser user, string route, string provider, AutoIssueStatus status, string reason)
    {
        var level = status == AutoIssueStatus.Failed ? LogLevel.Error : LogLevel.Information;
        logger.Log(level, AuditEvent, "監査: API キーの自動発行（経路 {Route}、IdP {Provider}、UserId {UserId}、結果 {Status}、分類 {Reason}）。",
            route, provider, user.UserId, status, reason);
        return new AutoIssueResult(status, status is AutoIssueStatus.Issued or AutoIssueStatus.AlreadyIssued ? user : null);
    }
}
