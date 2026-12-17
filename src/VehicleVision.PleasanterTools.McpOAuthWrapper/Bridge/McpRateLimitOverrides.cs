using System.Globalization;
using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 個別の上限の 1 件（#258）。Ids に挙げた対象へ、指定した項目だけを適用する。未指定（null）の項目は、この指定では決めない。
/// 値の意味は McpRateLimit の同名の項目と同じで、0 は無制限。
/// </summary>
public sealed class McpRateLimitOverrideEntry
{
    public List<int> Ids { get; set; } = [];
    public int? PerUserPerWindow { get; set; }
    public int? PerUserPerDay { get; set; }
    public int? MaxConcurrentPerUser { get; set; }
}

/// <summary>
/// 利用者・グループ・組織別の個別の上限（#258）。評価の順は 利用者 → グループ → 組織 → McpRateLimit の既定。
/// 項目ごとに、最初に指定のあった段を使う。同じ段で複数に当てはまるときは、厳しいほう（小さい上限。0 は無制限なので最も緩い）。
/// 全体の上限（GlobalPerWindow・MaxConcurrentGlobal）と窓の長さ・日の区切りは個別にできない。
/// </summary>
public sealed class McpRateLimitOverrides
{
    public List<McpRateLimitOverrideEntry> Users { get; set; } = [];
    public List<McpRateLimitOverrideEntry> Groups { get; set; } = [];
    public List<McpRateLimitOverrideEntry> Depts { get; set; } = [];

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsEmpty => Users.Count == 0 && Groups.Count == 0 && Depts.Count == 0;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesGroups => Groups.Count > 0;

    /// <summary>利用者の組織（Users.DeptId）が要るか。組織の段のほか、組織が所属するグループの判定にも使う。</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesDepts => Depts.Count > 0 || Groups.Count > 0;

    internal void Validate(List<string> problems)
    {
        Check("Users", Users, problems);
        Check("Groups", Groups, problems);
        Check("Depts", Depts, problems);
    }

    private static void Check(string tier, List<McpRateLimitOverrideEntry> entries, List<string> problems)
    {
        var seen = new HashSet<int>();
        for (var index = 0; index < entries.Count; index++)
        {
            var entry = entries[index];
            var path = $"McpRateLimit:Overrides:{tier}:{index}";
            if (entry is null)
            {
                problems.Add($"{path} が空です。");
                continue;
            }

            if (entry.Ids.Count == 0)
            {
                problems.Add($"{path}:Ids には 1 つ以上の ID が必要です。");
            }

            if (entry.PerUserPerWindow is null && entry.PerUserPerDay is null && entry.MaxConcurrentPerUser is null)
            {
                problems.Add($"{path} には上限の項目を 1 つ以上指定してください。");
            }

            CheckValue(problems, path, nameof(entry.PerUserPerWindow), entry.PerUserPerWindow, McpRateLimitOptions.MaxCount);
            CheckValue(problems, path, nameof(entry.PerUserPerDay), entry.PerUserPerDay, McpRateLimitOptions.MaxCount);
            CheckValue(problems, path, nameof(entry.MaxConcurrentPerUser), entry.MaxConcurrentPerUser, McpRateLimitOptions.MaxConcurrent);
            var own = new HashSet<int>();
            foreach (var id in entry.Ids)
            {
                if (id <= 0)
                {
                    problems.Add($"{path}:Ids は正の整数だけを指定してください。");
                }
                else if (!own.Add(id))
                {
                    problems.Add($"{path}:Ids に同じ ID が重複しています。");
                }
                else if (!seen.Add(id))
                {
                    problems.Add($"McpRateLimit:Overrides:{tier} で同じ対象（ID {id}）が複数の指定にあります。1 つにまとめてください。");
                }
            }
        }
    }

    private static void CheckValue(List<string> problems, string path, string name, int? value, int max)
    {
        if (value is < 0 || value > max)
        {
            problems.Add($"{path}:{name} は 0（無制限）～{max} で指定してください。");
        }
    }
}

/// <summary>ある利用者に適用する上限の 1 項目と、それを決めた指定（"user:5"・"group:12"・"dept:3"・"default"）。</summary>
internal readonly record struct EffectiveLimit(int Value, string Source);

internal sealed record EffectiveUserLimits(EffectiveLimit Window, EffectiveLimit Day, EffectiveLimit Concurrency)
{
    public const string DefaultSource = "default";

    public static EffectiveUserLimits From(McpRateLimitOptions defaults) => new(
        new(defaults.PerUserPerWindow, DefaultSource), new(defaults.PerUserPerDay, DefaultSource),
        new(defaults.MaxConcurrentPerUser, DefaultSource));
}

/// <summary>個別の上限の検索用の表。設定から一度だけ作り、要求ごとの DB 問い合わせは増やさない。</summary>
internal sealed class McpRateLimitOverrideIndex
{
    private delegate int? Item(McpRateLimitOverrideEntry entry);

    private static readonly Item Window = e => e.PerUserPerWindow;
    private static readonly Item Day = e => e.PerUserPerDay;
    private static readonly Item Concurrency = e => e.MaxConcurrentPerUser;

    private readonly Dictionary<int, McpRateLimitOverrideEntry> users = [];
    private readonly Dictionary<int, McpRateLimitOverrideEntry> groups = [];
    private readonly Dictionary<int, McpRateLimitOverrideEntry> depts = [];

    private McpRateLimitOverrideIndex() { }

    public static McpRateLimitOverrideIndex Empty { get; } = new();

    public bool HasGroups => groups.Count > 0;

    public static McpRateLimitOverrideIndex From(McpRateLimitOverrides overrides)
    {
        if (overrides.IsEmpty)
        {
            return Empty;
        }

        var index = new McpRateLimitOverrideIndex();
        Fill(index.users, overrides.Users);
        Fill(index.groups, overrides.Groups);
        Fill(index.depts, overrides.Depts);
        return index;
    }

    private static void Fill(Dictionary<int, McpRateLimitOverrideEntry> table, List<McpRateLimitOverrideEntry> entries)
    {
        foreach (var entry in entries)
        {
            foreach (var id in entry.Ids)
            {
                table[id] = entry;
            }
        }
    }

    /// <summary>グループの段を決めるのに所属が要るか。利用者の段だけで全項目が決まるなら要らない。</summary>
    public bool NeedsGroups(int userId) => HasGroups
        && !(users.TryGetValue(userId, out var entry)
            && entry.PerUserPerWindow is not null && entry.PerUserPerDay is not null && entry.MaxConcurrentPerUser is not null);

    /// <param name="groupIds">利用者が属するグループ（入れ子の親を含む）。読めなかったときは null（グループと組織の段は使わず、既定にする）。</param>
    public EffectiveUserLimits Resolve(McpRateLimitOptions defaults, int userId, int deptId, IReadOnlySet<int>? groupIds)
        => new(Pick(Window, defaults.PerUserPerWindow, userId, deptId, groupIds),
            Pick(Day, defaults.PerUserPerDay, userId, deptId, groupIds),
            Pick(Concurrency, defaults.MaxConcurrentPerUser, userId, deptId, groupIds));

    private EffectiveLimit Pick(Item item, int fallback, int userId, int deptId, IReadOnlySet<int>? groupIds)
    {
        if (users.TryGetValue(userId, out var user) && item(user) is { } byUser)
        {
            return new(byUser, $"user:{userId}");
        }

        if (groups.Values.Any(entry => item(entry) is not null))
        {
            // 所属を読めないと、グループの指定に当てはまるか分からない。緩いほうへ倒さず、既定を使う。
            if (groupIds is null)
            {
                return new(fallback, EffectiveUserLimits.DefaultSource);
            }

            EffectiveLimit? strictest = null;
            foreach (var id in groupIds.Order())
            {
                if (groups.TryGetValue(id, out var entry) && item(entry) is { } value
                    && (strictest is null || Stricter(value, strictest.Value.Value)))
                {
                    strictest = new(value, $"group:{id}");
                }
            }

            if (strictest is { } found)
            {
                return found;
            }
        }

        if (deptId > 0 && depts.TryGetValue(deptId, out var dept) && item(dept) is { } byDept)
        {
            return new(byDept, $"dept:{deptId}");
        }

        return new(fallback, EffectiveUserLimits.DefaultSource);
    }

    // 0 は無制限（最も緩い）。数値同士は小さいほうが厳しい。
    private static bool Stricter(int candidate, int current)
        => candidate != 0 && (current == 0 || candidate < current);
}

/// <summary>McpRateLimit:Overrides の設定の生の値の検査。綴りの違う項目・数値でない値・存在しない段を黙って捨てると、意図した個別の上限が効かなくなるため、起動時に拒否する。</summary>
internal static class McpRateLimitOverridesConfigCheck
{
    private static readonly string[] Tiers = ["Users", "Groups", "Depts"];
    private static readonly string[] Limits = ["PerUserPerWindow", "PerUserPerDay", "MaxConcurrentPerUser"];

    public static void Validate(IConfigurationSection overrides, List<string> problems)
    {
        if (overrides.Value is { Length: > 0 })
        {
            problems.Add("McpRateLimit:Overrides はオブジェクトで指定してください。");
        }

        foreach (var tier in overrides.GetChildren())
        {
            if (!Tiers.Contains(tier.Key, StringComparer.OrdinalIgnoreCase))
            {
                problems.Add($"McpRateLimit:Overrides:{tier.Key} は存在しない段です（Users・Groups・Depts のいずれか）。");
                continue;
            }

            if (tier.Value is { Length: > 0 })
            {
                problems.Add($"{tier.Path} は配列で指定してください。");
            }

            foreach (var entry in tier.GetChildren())
            {
                if (!IsIndex(entry.Key) || entry.Value is not null)
                {
                    problems.Add($"{entry.Path} は配列内の設定オブジェクトで指定してください。");
                    continue;
                }

                foreach (var child in entry.GetChildren())
                {
                    CheckEntryItem(child, problems);
                }
            }
        }
    }

    private static void CheckEntryItem(IConfigurationSection child, List<string> problems)
    {
        if (child.Key.Equals("Ids", StringComparison.OrdinalIgnoreCase))
        {
            if (child.Value is { Length: > 0 })
            {
                problems.Add($"{child.Path} は配列で指定してください。");
            }

            foreach (var id in child.GetChildren())
            {
                if (!IsIndex(id.Key) || id.GetChildren().Any()
                    || !int.TryParse(id.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) || number <= 0)
                {
                    problems.Add($"{child.Path} の {id.Key} 番目が正の整数ではありません。");
                }
            }
        }
        else if (!Limits.Contains(child.Key, StringComparer.OrdinalIgnoreCase))
        {
            problems.Add($"{child.Path} は未知の項目です。");
        }
        else if (child.GetChildren().Any()
            || !string.IsNullOrEmpty(child.Value) && !int.TryParse(child.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
        {
            problems.Add($"{child.Path} が整数ではありません。");
        }
    }

    private static bool IsIndex(string key) => int.TryParse(key, NumberStyles.None, CultureInfo.InvariantCulture, out _);
}
