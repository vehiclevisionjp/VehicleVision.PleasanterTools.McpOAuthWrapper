using CoreSecurity = VehicleVision.PleasanterTools.Core.Security;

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
/// テナント・組織・グループ・利用者の照合は、共通部品 Core.Security の評価器（#315）に任せる。
/// ここに残すのは、Core の規則で表せないテナント管理者・グループ管理者の規則、グループの入れ子の展開、
/// 拒否の理由の細かい分類（Core は拒否の理由を 1 つにまとめるため、種類ごとに評価して分ける）。
/// </summary>
public sealed class AccessEvaluator
{
    private readonly AccessRulesOptions options;
    private readonly GroupHierarchy hierarchy;
    private readonly HashSet<int> allowManagedGroups, denyManagedGroups;
    private readonly CoreSecurity.AccessRules denyTenantRules, denyUserRules, denyDeptRules, denyGroupRules, allowRules;

    public AccessEvaluator(AccessRulesOptions options, GroupHierarchy? hierarchy = null)
    {
        var problems = options.Validate();
        if (problems.Count > 0)
        {
            throw new ArgumentException("ConnectionAccess is invalid: " + string.Join(" ", problems), nameof(options));
        }

        this.options = options;
        this.hierarchy = hierarchy ?? GroupHierarchy.Empty;
        allowManagedGroups = [.. options.Allow.GroupManagerIds];
        denyManagedGroups = [.. options.Deny.GroupManagerIds];
        denyTenantRules = DenyRules(new CoreSecurity.AccessRule { Tenants = ToLong(options.Deny.TenantIds) });
        denyUserRules = DenyRules(new CoreSecurity.AccessRule { Users = ToLong(options.Deny.UserIds) });
        denyDeptRules = DenyRules(new CoreSecurity.AccessRule { Depts = ToLong(options.Deny.DeptIds) });
        denyGroupRules = DenyRules(new CoreSecurity.AccessRule { Groups = ToLong(options.Deny.GroupIds) });
        allowRules = new CoreSecurity.AccessRules
        {
            Allow = new CoreSecurity.AccessRule
            {
                Tenants = ToLong(options.Allow.TenantIds),
                Depts = ToLong(options.Allow.DeptIds),
                Groups = ToLong(options.Allow.GroupIds),
                Users = ToLong(options.Allow.UserIds)
            }
        };
    }

    private static CoreSecurity.AccessRules DenyRules(CoreSecurity.AccessRule deny) => new() { Deny = deny };

    private static long[] ToLong(IEnumerable<int> ids) => [.. ids.Select(id => (long)id)];

    private static bool Denies(CoreSecurity.AccessRules rules, AccessSubject subject, IReadOnlyCollection<long> groupIds)
        => !CoreSecurity.AccessEvaluator.Evaluate(rules, subject.TenantId, subject.UserId, subject.DeptId, groupIds).Allowed;

    public bool UsesGroups => options.UsesGroups;

    public AccessDecision Evaluate(AccessSubject subject)
    {
        IReadOnlyCollection<long> noGroups = [];
        if (Denies(denyTenantRules, subject, noGroups))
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

        if (Denies(denyUserRules, subject, noGroups))
        {
            return new AccessDecision(false, AccessReason.DeniedUser);
        }

        if (Denies(denyDeptRules, subject, noGroups))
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

        IReadOnlyCollection<long> groups = noGroups;
        if (options.UsesGroups)
        {
            var expansion = hierarchy.ExpandToAncestors(subject.DirectGroupIds, options.MaxGroupDepth, options.MaxGroupCount);
            groups = [.. expansion.GroupIds.Select(id => (long)id)];
            if (Denies(denyGroupRules, subject, groups))
            {
                return new AccessDecision(false, AccessReason.DeniedGroup);
            }

            if (expansion.LimitExceeded)
            {
                return new AccessDecision(false, AccessReason.GroupLimitExceeded);
            }
        }

        if (options.Allow.IsEmpty)
        {
            return new AccessDecision(true, AccessReason.AllowedNoAllowRules);
        }

        // Core は許可の指定が空だと「制限なし」で通すため、管理者の規則だけが許可にあるときは一致なしとして扱う。
        var allowed = (!allowRules.Allow.IsEmpty && !Denies(allowRules, subject, groups))
            || options.Allow.TenantManagers && subject.IsTenantManager == true
            || subject.ManagedGroupIds?.Any(allowManagedGroups.Contains) == true;
        return allowed
            ? new AccessDecision(true, AccessReason.Allowed)
            : new AccessDecision(false, AccessReason.NotInAllowList);
    }
}
