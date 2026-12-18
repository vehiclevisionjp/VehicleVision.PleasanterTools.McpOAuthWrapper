using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

/// <summary>対象の決定に使う Users の列。API キーの値は読まず、有無だけを持つ。</summary>
/// <param name="AllowApi">Users.AllowApi（テナントの API 禁止を、この利用者だけ上書きして許す）。</param>
/// <param name="TimeZone">Users.TimeZone（契約の期限の比較に使う時刻帯）。</param>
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
    string? UserSettings,
    bool AllowApi = false,
    string? TimeZone = null);

/// <summary>API の可否の判定に使う Tenants の列。</summary>
public sealed record TenantRow(bool DisableApi, string? ContractSettings, DateTime? ContractDeadline);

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

    // テナントの行がなければ null（本体と同じく契約なし・期限なし・DisableApi 偽として扱う）。
    Task<TenantRow?> ReadTenantAsync(int tenantId, CancellationToken cancellationToken);

    Task<GroupDirectory> ReadGroupsAsync(int tenantId, CancellationToken cancellationToken);
}
