using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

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
