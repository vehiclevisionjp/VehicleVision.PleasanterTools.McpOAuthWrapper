namespace VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

/// <summary>判定の理由。</summary>
public enum AccessReason
{
    /// <summary>許可の一覧に一致した。</summary>
    Allowed,

    /// <summary>許可の一覧が未設定なので全員を許可した。</summary>
    AllowedNoAllowRules,

    DeniedTenant,
    DeniedDept,
    DeniedGroup,
    DeniedUser,

    /// <summary>許可の一覧があり、どれにも一致しなかった。</summary>
    NotInAllowList,

    /// <summary>入れ子のグループが上限を超え、判定できないため拒否した（安全側）。</summary>
    GroupLimitExceeded,
    DeniedTenantManager,
    TenantManagerUnknown,
    DeniedGroupManager,
    GroupManagersUnknown
}

public readonly record struct AccessDecision(bool IsAllowed, AccessReason Reason);

/// <summary>
/// 許可・拒否リストの評価。拒否が許可に勝つ。許可の一覧がすべて空なら全員を許可する。
/// グループの規則があるときだけ、入れ子を展開する。上限を超えて判定できないときは拒否する。
/// </summary>
public sealed class AccessEvaluator
{
    private readonly AccessRulesOptions options;
    private readonly GroupHierarchy hierarchy;
    private readonly HashSet<int> allowTenants, allowDepts, allowGroups, allowUsers;
    private readonly HashSet<int> denyTenants, denyDepts, denyGroups, denyUsers;
    private readonly HashSet<int> allowManagedGroups, denyManagedGroups;

    public AccessEvaluator(AccessRulesOptions options, GroupHierarchy? hierarchy = null)
    {
        var problems = options.Validate();
        if (problems.Count > 0)
        {
            throw new ArgumentException("ConnectionAccess is invalid: " + string.Join(" ", problems), nameof(options));
        }

        this.options = options;
        this.hierarchy = hierarchy ?? GroupHierarchy.Empty;
        allowTenants = [.. options.Allow.TenantIds];
        allowDepts = [.. options.Allow.DeptIds];
        allowGroups = [.. options.Allow.GroupIds];
        allowUsers = [.. options.Allow.UserIds];
        denyTenants = [.. options.Deny.TenantIds];
        denyDepts = [.. options.Deny.DeptIds];
        denyGroups = [.. options.Deny.GroupIds];
        denyUsers = [.. options.Deny.UserIds];
        allowManagedGroups = [.. options.Allow.GroupManagerIds];
        denyManagedGroups = [.. options.Deny.GroupManagerIds];
    }

    public bool UsesGroups => options.UsesGroups;

    public AccessDecision Evaluate(AccessSubject subject)
    {
        if (denyTenants.Contains(subject.TenantId))
        {
            return new AccessDecision(false, AccessReason.DeniedTenant);
        }

        if (options.UsesTenantManagers && !subject.IsTenantManager.HasValue)
        {
            return new AccessDecision(false, AccessReason.TenantManagerUnknown);
        }

        if (options.Deny.TenantManagers && subject.IsTenantManager == true)
        {
            return new AccessDecision(false, AccessReason.DeniedTenantManager);
        }

        if (denyUsers.Contains(subject.UserId))
        {
            return new AccessDecision(false, AccessReason.DeniedUser);
        }

        if (subject.DeptId > 0 && denyDepts.Contains(subject.DeptId))
        {
            return new AccessDecision(false, AccessReason.DeniedDept);
        }

        if (options.UsesGroupManagers && subject.ManagedGroupIds is null)
        {
            return new AccessDecision(false, AccessReason.GroupManagersUnknown);
        }

        if (subject.ManagedGroupIds?.Any(denyManagedGroups.Contains) == true)
        {
            return new AccessDecision(false, AccessReason.DeniedGroupManager);
        }

        IReadOnlySet<int> groups = new HashSet<int>();
        if (options.UsesGroups)
        {
            var expansion = hierarchy.ExpandToAncestors(subject.DirectGroupIds, options.MaxGroupDepth, options.MaxGroupCount);
            if (expansion.GroupIds.Any(denyGroups.Contains))
            {
                return new AccessDecision(false, AccessReason.DeniedGroup);
            }

            if (expansion.LimitExceeded)
            {
                return new AccessDecision(false, AccessReason.GroupLimitExceeded);
            }

            groups = expansion.GroupIds;
        }

        if (options.Allow.IsEmpty)
        {
            return new AccessDecision(true, AccessReason.AllowedNoAllowRules);
        }

        var allowed = allowTenants.Contains(subject.TenantId)
            || options.Allow.TenantManagers && subject.IsTenantManager == true
            || allowUsers.Contains(subject.UserId)
            || (subject.DeptId > 0 && allowDepts.Contains(subject.DeptId))
            || groups.Any(allowGroups.Contains)
            || subject.ManagedGroupIds?.Any(allowManagedGroups.Contains) == true;
        return allowed
            ? new AccessDecision(true, AccessReason.Allowed)
            : new AccessDecision(false, AccessReason.NotInAllowList);
    }
}
