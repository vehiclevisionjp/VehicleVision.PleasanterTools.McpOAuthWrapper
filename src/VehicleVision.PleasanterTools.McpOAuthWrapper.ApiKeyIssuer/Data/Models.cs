using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

/// <summary>対応する DBMS（ラッパーの Rds.json の Dbms と同じ名前）。</summary>
public enum Dbms
{
    SqlServer,
    PostgreSql,
    MySql
}

public static class DbmsNames
{
    public const string List = "SQLServer | PostgreSQL | MySQL";

    public static bool TryParse(string? value, out Dbms dbms)
    {
        switch (value?.Trim().ToLowerInvariant())
        {
            case "sqlserver":
                dbms = Dbms.SqlServer;
                return true;
            case "postgresql":
                dbms = Dbms.PostgreSql;
                return true;
            case "mysql":
                dbms = Dbms.MySql;
                return true;
            default:
                dbms = default;
                return false;
        }
    }

    public static string Display(Dbms dbms) => dbms switch
    {
        Dbms.SqlServer => "SQLServer",
        Dbms.PostgreSql => "PostgreSQL",
        _ => "MySQL"
    };

    public static string Quote(Dbms dbms, string identifier) => dbms switch
    {
        Dbms.SqlServer => $"[{identifier}]",
        Dbms.MySql => $"`{identifier}`",
        _ => $"\"{identifier}\""
    };
}

/// <summary>対象の決定に使う Users の列。API キーの値は読まず、有無だけを持つ。</summary>
public sealed record UserRow(
    int TenantId,
    int UserId,
    int DeptId,
    bool HasApiKey,
    bool Disabled,
    bool Lockout,
    DateTime? LoginExpirationLimit,
    int LoginExpirationPeriod,
    DateTime? LastLoginTime,
    string? UserSettings);

/// <summary>グループの読み取り結果（テナント内）。</summary>
/// <param name="Edges">親子関係（GroupChildren）。</param>
/// <param name="DisabledGroupIds">無効なグループ。</param>
/// <param name="DirectMembers">直接所属の行（GroupMembers の ChildGroup = false。DeptId または UserId のどちらかが正）。</param>
public sealed record GroupDirectory(
    IReadOnlyList<GroupEdge> Edges,
    IReadOnlyCollection<int> DisabledGroupIds,
    IReadOnlyList<(int GroupId, int DeptId, int UserId)> DirectMembers)
{
    public static GroupDirectory None { get; } = new([], [], []);
}

/// <summary>読み取り専用の資格情報で動く部分。</summary>
public interface IUserDirectory
{
    Task<IReadOnlyList<UserRow>> ReadUsersAsync(int tenantId, CancellationToken cancellationToken);

    Task<GroupDirectory> ReadGroupsAsync(int tenantId, CancellationToken cancellationToken);
}

/// <summary>書き込み用の資格情報で動く部分。更新するのは Users.ApiKey だけ。</summary>
public interface IApiKeyStore
{
    /// <summary>
    /// ApiKey が空の行だけを更新する。更新したら true、すでにキーがある（または行がない）ときは false。
    /// </summary>
    Task<bool> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken);
}
