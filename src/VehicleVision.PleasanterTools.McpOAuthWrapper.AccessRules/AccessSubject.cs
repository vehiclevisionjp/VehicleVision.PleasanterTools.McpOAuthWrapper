namespace VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

/// <summary>判定の対象。DB の読み取りは呼び出し側が行い、結果をここへ渡す。</summary>
/// <param name="TenantId">テナント ID。</param>
/// <param name="UserId">利用者 ID。</param>
/// <param name="DeptId">組織 ID（Users.DeptId。所属なしは 0）。</param>
/// <param name="DirectGroupIds">直接所属するグループ ID（利用者または組織としての所属。入れ子の親は含めない）。</param>
public sealed record AccessSubject(int TenantId, int UserId, int DeptId, IReadOnlyCollection<int> DirectGroupIds)
{
    public bool? IsTenantManager { get; init; }
    public IReadOnlyCollection<int>? ManagedGroupIds { get; init; }
}
