namespace VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

/// <summary>許可または拒否の一覧。</summary>
public sealed class AccessRuleSet
{
    public List<int> TenantIds { get; set; } = [];
    public bool TenantManagers { get; set; }
    public List<int> DeptIds { get; set; } = [];
    public List<int> GroupIds { get; set; } = [];
    public List<int> GroupManagerIds { get; set; } = [];
    public List<int> UserIds { get; set; } = [];

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsEmpty => TenantIds.Count == 0 && !TenantManagers && DeptIds.Count == 0
        && GroupIds.Count == 0 && GroupManagerIds.Count == 0 && UserIds.Count == 0;
}

/// <summary>
/// 許可・拒否リストの設定（設定の節名は <c>ConnectionAccess</c>）。
/// 許可が空なら全員を許可し、拒否が許可に勝つ。
/// </summary>
public class AccessRulesOptions
{
    public const int DefaultMaxGroupDepth = 30;
    public const int DefaultMaxGroupCount = 10000;

    public AccessRuleSet Allow { get; set; } = new();
    public AccessRuleSet Deny { get; set; } = new();

    /// <summary>入れ子のグループをたどる深さの上限（本体の GroupsDepthMax の既定に合わせる）。</summary>
    public int MaxGroupDepth { get; set; } = DefaultMaxGroupDepth;

    /// <summary>1 人あたりに展開するグループ数の上限。</summary>
    public int MaxGroupCount { get; set; } = DefaultMaxGroupCount;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesGroups => Allow.GroupIds.Count > 0 || Deny.GroupIds.Count > 0;

    /// <summary>組織の規則があるか。</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesDepts => Allow.DeptIds.Count > 0 || Deny.DeptIds.Count > 0;

    /// <summary>利用者の組織（Users.DeptId）の読み取りが要るか。組織の規則のほか、組織が所属するグループの判定にも使う。</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool NeedsDeptColumn => UsesDepts || UsesGroups || UsesGroupManagers;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesGroupManagers => Allow.GroupManagerIds.Count > 0 || Deny.GroupManagerIds.Count > 0;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesTenantManagers => Allow.TenantManagers || Deny.TenantManagers;

    /// <summary>規則が 1 つでもあるか。ないときは全員を許可する（判定のための読み取りも行わない）。</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool HasRules => !Allow.IsEmpty || !Deny.IsEmpty;

    /// <summary>設定の問題を返す（問題がなければ空）。値そのものは含めない。</summary>
    public IReadOnlyList<string> Validate()
    {
        var problems = new List<string>();
        CheckIds("Allow.TenantIds", Allow.TenantIds, problems);
        CheckIds("Allow.DeptIds", Allow.DeptIds, problems);
        CheckIds("Allow.GroupIds", Allow.GroupIds, problems);
        CheckIds("Allow.GroupManagerIds", Allow.GroupManagerIds, problems);
        CheckIds("Allow.UserIds", Allow.UserIds, problems);
        CheckIds("Deny.TenantIds", Deny.TenantIds, problems);
        CheckIds("Deny.DeptIds", Deny.DeptIds, problems);
        CheckIds("Deny.GroupIds", Deny.GroupIds, problems);
        CheckIds("Deny.GroupManagerIds", Deny.GroupManagerIds, problems);
        CheckIds("Deny.UserIds", Deny.UserIds, problems);
        if (MaxGroupDepth is < 1 or > 1000)
        {
            problems.Add("MaxGroupDepth must be from 1 to 1000.");
        }

        if (MaxGroupCount is < 1 or > 1_000_000)
        {
            problems.Add("MaxGroupCount must be from 1 to 1000000.");
        }

        return problems;
    }

    private static void CheckIds(string name, List<int> ids, List<string> problems)
    {
        // 0 は「所属なし」（DeptId = 0 など）を表すため、一致させない。
        if (ids.Any(id => id <= 0))
        {
            problems.Add($"{name} must contain positive integers only.");
        }
    }
}
