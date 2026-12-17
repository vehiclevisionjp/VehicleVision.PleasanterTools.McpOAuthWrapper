using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Tests;

/// <summary>Core.Security の評価器へ付け替えた評価器が、付け替え前（参照実装）と同じ結果を返すことを確かめる（#315）。</summary>
public sealed class AccessEvaluatorParityTests
{
    private const int IdRange = 4;

    private static List<int> Pick(Random random)
    {
        var ids = new List<int>();
        if (random.Next(3) == 0)
        {
            return ids;
        }

        for (var id = 1; id <= IdRange; id++)
        {
            if (random.Next(3) == 0)
            {
                ids.Add(id);
            }
        }

        return ids;
    }

    private static AccessRuleSet RuleSet(Random random) => new()
    {
        TenantIds = Pick(random),
        DeptIds = Pick(random),
        GroupIds = Pick(random),
        GroupManagerIds = Pick(random),
        UserIds = Pick(random),
        TenantManagers = random.Next(4) == 0
    };

    private static void AssertSame(AccessRulesOptions options, GroupHierarchy hierarchy, AccessSubject subject, string label)
    {
        var expected = new ReferenceAccessEvaluator(options, hierarchy).Evaluate(subject);
        var actual = new AccessEvaluator(options, hierarchy).Evaluate(subject);
        Assert.True(expected == actual, $"{label}: expected {expected}, actual {actual}");
    }

    [Fact]
    public void 乱数で作った規則と利用者の組み合わせで付け替え前と同じ結果になる()
    {
        var random = new Random(315);
        var compared = 0;
        var seen = new HashSet<AccessReason>();
        for (var i = 0; i < 4000; i++)
        {
            var options = new AccessRulesOptions
            {
                Allow = RuleSet(random),
                Deny = RuleSet(random),
                MaxGroupDepth = random.Next(1, 4),
                MaxGroupCount = random.Next(1, 6)
            };
            var edges = new List<GroupEdge>();
            for (var e = random.Next(0, 6); e > 0; e--)
            {
                edges.Add(new GroupEdge(random.Next(1, IdRange + 1), random.Next(1, IdRange + 1)));
            }

            var disabled = random.Next(4) == 0 ? new[] { random.Next(1, IdRange + 1) } : [];
            var hierarchy = new GroupHierarchy(edges, disabled);
            for (var s = 0; s < 12; s++)
            {
                var subject = new AccessSubject(
                    random.Next(0, IdRange + 1),
                    random.Next(0, IdRange + 1),
                    random.Next(-1, IdRange + 1),
                    [.. Enumerable.Range(1, IdRange).Where(_ => random.Next(3) == 0)])
                {
                    IsTenantManager = random.Next(3) == 0 ? null : random.Next(2) == 0,
                    ManagedGroupIds = random.Next(3) == 0 ? null : [.. Enumerable.Range(1, IdRange).Where(_ => random.Next(3) == 0)]
                };
                AssertSame(options, hierarchy, subject, $"case {i}/{s}");
                seen.Add(new ReferenceAccessEvaluator(options, hierarchy).Evaluate(subject).Reason);
                compared++;
            }
        }

        Assert.Equal(48000, compared);
        Assert.Equal(Enum.GetValues<AccessReason>().Length, seen.Count);
    }

    [Fact]
    public void 部署とテナントと利用者を網羅した組み合わせで付け替え前と同じ結果になる()
    {
        int[][] lists = [[], [1], [2], [1, 2]];
        foreach (var allowTenants in lists)
        {
            foreach (var allowDepts in lists)
            {
                foreach (var denyTenants in lists)
                {
                    foreach (var denyDepts in lists)
                    {
                        var options = new AccessRulesOptions
                        {
                            Allow = { TenantIds = [.. allowTenants], DeptIds = [.. allowDepts], UserIds = [1] },
                            Deny = { TenantIds = [.. denyTenants], DeptIds = [.. denyDepts], UserIds = [2] }
                        };
                        foreach (var tenant in new[] { 0, 1, 2, 3 })
                        {
                            foreach (var dept in new[] { 0, -1, 1, 2, 3 })
                            {
                                foreach (var user in new[] { 1, 2, 3 })
                                {
                                    AssertSame(options, GroupHierarchy.Empty, new AccessSubject(tenant, user, dept, []),
                                        $"{tenant}/{dept}/{user}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    [Fact]
    public void 入れ子のグループと拒否優先の境界で付け替え前と同じ結果になる()
    {
        var hierarchy = new GroupHierarchy([new GroupEdge(2, 1), new GroupEdge(3, 2)], []);
        AccessRuleSet[] sets =
        [
            new(), new() { GroupIds = [3] }, new() { GroupIds = [1] }, new() { GroupIds = [9] }
        ];
        foreach (var allow in sets)
        {
            foreach (var deny in sets)
            {
                foreach (var direct in new[] { Array.Empty<int>(), [1], [3], [9] })
                {
                    var options = new AccessRulesOptions { Allow = allow, Deny = deny };
                    AssertSame(options, hierarchy, new AccessSubject(1, 1, 0, direct), "groups");
                }
            }
        }
    }
}
