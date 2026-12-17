using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Tests;

/// <summary>
/// Core.Security の評価器へ付け替える前（#315）の判定を、そのまま写した参照実装。
/// 突き合わせ試験で「正」として使う。製品のコードからは参照しない。
/// </summary>
internal sealed class ReferenceAccessEvaluator
{
    private readonly AccessRulesOptions options;
    private readonly GroupHierarchy hierarchy;
    private readonly HashSet<int> allowTenants, allowDepts, allowGroups, allowUsers;
    private readonly HashSet<int> denyTenants, denyDepts, denyGroups, denyUsers;
    private readonly HashSet<int> allowManagedGroups, denyManagedGroups;

    public ReferenceAccessEvaluator(AccessRulesOptions options, GroupHierarchy? hierarchy = null)
    {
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
