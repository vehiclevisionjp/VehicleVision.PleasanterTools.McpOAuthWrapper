using System.Text.Json;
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
    GroupLimitExceeded
}

/// <summary>予行の結果。利用者 ID だけを持ち、キーの値は持たない。</summary>
public sealed record IssuePlan(
    int TenantId,
    int TotalUsers,
    IReadOnlyList<int> TargetUserIds,
    IReadOnlyDictionary<ExclusionReason, int> Excluded);

/// <summary>対象の決定。ラッパーの CanUseApi と同じ判定（無効・ロックアウト・利用期限）に、API 禁止と許可・拒否リストを加える。</summary>
public static class IssuePlanner
{
    private static readonly DateTime Epoch = new(1900, 1, 1);

    public static IssuePlan Plan(int tenantId, IReadOnlyList<UserRow> users, GroupDirectory groups,
        AccessRulesOptions rules, DateTime databaseNow)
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

        var excluded = new Dictionary<ExclusionReason, int>();
        var targets = new List<int>();
        foreach (var user in users)
        {
            var reason = Classify(user, databaseNow, evaluator, byUser, byDept);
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

    private static ExclusionReason? Classify(UserRow user, DateTime now, AccessEvaluator evaluator,
        Dictionary<int, List<int>> byUser, Dictionary<int, List<int>> byDept)
    {
        if (user.HasApiKey)
        {
            return ExclusionReason.HasApiKey;
        }

        if (user.Disabled)
        {
            return ExclusionReason.Disabled;
        }

        if (user.Lockout)
        {
            return ExclusionReason.Lockout;
        }

        if (IsExpired(user, now))
        {
            return ExclusionReason.LoginExpired;
        }

        if (IsApiDisabled(user.UserSettings))
        {
            return ExclusionReason.ApiDisabled;
        }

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
        if (decision.IsAllowed)
        {
            return null;
        }

        return decision.Reason == AccessReason.GroupLimitExceeded
            ? ExclusionReason.GroupLimitExceeded
            : ExclusionReason.RuleDenied;
    }

    private static bool IsExpired(UserRow user, DateTime now)
        => (user.LoginExpirationLimit is { } limit && limit > Epoch && limit <= now)
            || (user.LoginExpirationPeriod > 0 && user.LastLoginTime is { } last && last > Epoch
                && last.AddDays(user.LoginExpirationPeriod) <= now);

    /// <summary>
    /// 利用者ごとの API 禁止（Users.UserSettings の JSON の DisableApi）。読めない設定は、安全側で禁止として扱う。
    /// </summary>
    internal static bool IsApiDisabled(string? userSettings)
    {
        if (string.IsNullOrWhiteSpace(userSettings))
        {
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(userSettings);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return true;
            }

            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (property.NameEquals("DisableApi") || string.Equals(property.Name, "DisableApi", StringComparison.OrdinalIgnoreCase))
                {
                    return property.Value.ValueKind == JsonValueKind.True;
                }
            }

            return false;
        }
        catch (JsonException)
        {
            return true;
        }
    }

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
