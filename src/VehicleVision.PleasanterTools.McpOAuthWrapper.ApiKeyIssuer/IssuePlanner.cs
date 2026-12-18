using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer;

/// <summary>対象から外れた理由。</summary>
public enum ExclusionReason
{
    HasApiKey,
    Disabled,
    Lockout,
    LoginExpired,
    ApiDisabled,
    RuleDenied,
    GroupLimitExceeded,
    TenantNotFound,
    ContractExpired,
    ContractApiDisabled
}

/// <summary>予行の結果。利用者 ID だけを持ち、キーの値は持たない。</summary>
public sealed record IssuePlan(
    int TenantId,
    int TotalUsers,
    IReadOnlyList<int> TargetUserIds,
    IReadOnlyDictionary<ExclusionReason, int> Excluded);

/// <summary>
/// 対象の決定。ログイン中の自動発行（McpServer と同じ順）と同じく、許可・拒否リスト → 利用者の有効性と API の可否
/// （本体と同じ判定、ApiAccessRule）→ ラッパーのログインの利用期限 → キーが空か、の順に判定する。
/// </summary>
public static class IssuePlanner
{
    private static readonly DateTime Epoch = new(1900, 1, 1);

    /// <param name="tenant">Tenants の行（なければ null で、全員を外す）。</param>
    /// <param name="utcNow">現在（UTC）。</param>
    /// <param name="databaseTimeZone">DB の時刻帯（ログインの利用期限の比較と、利用者の時刻帯がないときの契約の期限の比較に使う）。</param>
    public static IssuePlan Plan(int tenantId, IReadOnlyList<UserRow> users, TenantRow? tenant, GroupDirectory groups,
        AccessRulesOptions rules, DateTime utcNow, TimeZoneInfo databaseTimeZone)
    {
        var hierarchy = new GroupHierarchy(groups.Edges, groups.DisabledGroupIds);
        var evaluator = new AccessEvaluator(rules, hierarchy);
        var byUser = new Dictionary<int, List<int>>();
        var byDept = new Dictionary<int, List<int>>();
        if (evaluator.UsesGroups)
        {
            foreach (var (groupId, deptId, userId) in groups.DirectMembers)
            {
                if (userId > 0)
                {
                    Add(byUser, userId, groupId);
                }
                else if (deptId > 0)
                {
                    Add(byDept, deptId, groupId);
                }
            }
        }

        var databaseNow = TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utcNow, DateTimeKind.Utc), databaseTimeZone);
        var excluded = new Dictionary<ExclusionReason, int>();
        var targets = new List<int>();
        foreach (var user in users)
        {
            var reason = Classify(user, tenant, utcNow, databaseNow, databaseTimeZone, evaluator, byUser, byDept);
            if (reason is { } value)
            {
                excluded[value] = excluded.GetValueOrDefault(value) + 1;
            }
            else
            {
                targets.Add(user.UserId);
            }
        }

        return new IssuePlan(tenantId, users.Count, targets, excluded);
    }

    private static ExclusionReason? Classify(UserRow user, TenantRow? tenant, DateTime utcNow, DateTime databaseNow, TimeZoneInfo databaseTimeZone,
        AccessEvaluator evaluator, Dictionary<int, List<int>> byUser, Dictionary<int, List<int>> byDept)
    {
        var direct = new HashSet<int>();
        if (byUser.TryGetValue(user.UserId, out var userGroups))
        {
            direct.UnionWith(userGroups);
        }

        if (user.DeptId > 0 && byDept.TryGetValue(user.DeptId, out var deptGroups))
        {
            direct.UnionWith(deptGroups);
        }

        var decision = evaluator.Evaluate(new AccessSubject(user.TenantId, user.UserId, user.DeptId, direct));
        if (!decision.IsAllowed)
        {
            return decision.Reason == AccessReason.GroupLimitExceeded
                ? ExclusionReason.GroupLimitExceeded
                : ExclusionReason.RuleDenied;
        }

        var facts = new ApiAccessFacts(user.Disabled, user.Lockout, user.AllowApi, user.UserSettings, user.TimeZone,
            tenant is not null, tenant?.DisableApi ?? false, tenant?.ContractSettings, tenant?.ContractDeadline);
        switch (ApiAccessRule.Evaluate(facts, utcNow, databaseTimeZone))
        {
            case ApiAccessVerdict.TenantNotFound:
                return ExclusionReason.TenantNotFound;
            case ApiAccessVerdict.ContractExpired:
                return ExclusionReason.ContractExpired;
            case ApiAccessVerdict.ContractApiDisabled:
                return ExclusionReason.ContractApiDisabled;
            case ApiAccessVerdict.Disabled:
                return ExclusionReason.Disabled;
            case ApiAccessVerdict.Lockout:
                return ExclusionReason.Lockout;
            case ApiAccessVerdict.ApiDisabled:
                return ExclusionReason.ApiDisabled;
        }

        // ラッパーのログイン（CanUseApi）の利用期限。本体は API キーの要求では見ないが、ラッパーはこの利用者のログインを通さないため外す。
        if (IsExpired(user, databaseNow))
        {
            return ExclusionReason.LoginExpired;
        }

        return user.HasApiKey ? ExclusionReason.HasApiKey : null;
    }

    private static bool IsExpired(UserRow user, DateTime now)
        => (user.LoginExpirationLimit is { } limit && limit > Epoch && limit <= now)
            || (user.LoginExpirationPeriod > 0 && user.LastLoginTime is { } last && last > Epoch
                && last.AddDays(user.LoginExpirationPeriod) <= now);
    private static void Add(Dictionary<int, List<int>> map, int key, int value)
    {
        if (!map.TryGetValue(key, out var list))
        {
            list = [];
            map[key] = list;
        }

        list.Add(value);
    }
}
