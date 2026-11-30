using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Tests;

public sealed class AccessEvaluatorTests
{
    private static AccessSubject Subject(int user = 10, int dept = 0, int tenant = 1, params int[] groups)
        => new(tenant, user, dept, groups);

    private static AccessEvaluator Evaluator(AccessRulesOptions options, params (int Parent, int Child)[] edges)
        => new(options, new GroupHierarchy(edges.Select(e => new GroupEdge(e.Parent, e.Child)), []));

    [Fact]
    public void 許可も拒否も未設定なら全員を許可する()
    {
        var decision = Evaluator(new AccessRulesOptions()).Evaluate(Subject());
        Assert.True(decision.IsAllowed);
        Assert.Equal(AccessReason.AllowedNoAllowRules, decision.Reason);
    }

    [Fact]
    public void 許可の一覧があれば一致した人だけを許可する()
    {
        var options = new AccessRulesOptions { Allow = { UserIds = [10], DeptIds = [5] } };
        var evaluator = Evaluator(options);
        Assert.True(evaluator.Evaluate(Subject(user: 10)).IsAllowed);
        Assert.True(evaluator.Evaluate(Subject(user: 11, dept: 5)).IsAllowed);
        var other = evaluator.Evaluate(Subject(user: 12, dept: 6));
        Assert.False(other.IsAllowed);
        Assert.Equal(AccessReason.NotInAllowList, other.Reason);
    }

    [Fact]
    public void 拒否は許可に勝つ()
    {
        var options = new AccessRulesOptions { Allow = { DeptIds = [5] }, Deny = { UserIds = [10] } };
        var decision = Evaluator(options).Evaluate(Subject(user: 10, dept: 5));
        Assert.False(decision.IsAllowed);
        Assert.Equal(AccessReason.DeniedUser, decision.Reason);
    }

    [Fact]
    public void テナントの許可と拒否を判定する()
    {
        var allow = Evaluator(new AccessRulesOptions { Allow = { TenantIds = [1] } });
        Assert.True(allow.Evaluate(Subject(tenant: 1)).IsAllowed);
        Assert.False(allow.Evaluate(Subject(tenant: 2)).IsAllowed);
        var deny = Evaluator(new AccessRulesOptions { Deny = { TenantIds = [1] } });
        Assert.Equal(AccessReason.DeniedTenant, deny.Evaluate(Subject(tenant: 1)).Reason);
    }

    [Fact]
    public void 組織なしの利用者は組織の規則に一致しない()
    {
        var evaluator = Evaluator(new AccessRulesOptions { Deny = { DeptIds = [5] } });
        Assert.True(evaluator.Evaluate(Subject(dept: 0)).IsAllowed);
        Assert.Equal(AccessReason.DeniedDept, evaluator.Evaluate(Subject(dept: 5)).Reason);
    }

    [Fact]
    public void 子グループの所属者は親グループの許可に含まれる()
    {
        // 3 の親は 2、2 の親は 1。利用者は 3 に直接所属。
        var evaluator = Evaluator(new AccessRulesOptions { Allow = { GroupIds = [1] } }, (2, 3), (1, 2));
        Assert.True(evaluator.Evaluate(Subject(groups: 3)).IsAllowed);
        Assert.False(evaluator.Evaluate(Subject(groups: 9)).IsAllowed);
    }

    [Fact]
    public void 親グループの所属者は子グループの拒否に含まれない()
    {
        var evaluator = Evaluator(new AccessRulesOptions { Deny = { GroupIds = [3] } }, (2, 3));
        Assert.True(evaluator.Evaluate(Subject(groups: 2)).IsAllowed);
        Assert.Equal(AccessReason.DeniedGroup, evaluator.Evaluate(Subject(groups: 3)).Reason);
    }

    [Fact]
    public void 入れ子の子グループの拒否は親グループの許可に勝つ()
    {
        var options = new AccessRulesOptions { Allow = { GroupIds = [1] }, Deny = { GroupIds = [3] } };
        var evaluator = Evaluator(options, (2, 3), (1, 2));
        Assert.Equal(AccessReason.DeniedGroup, evaluator.Evaluate(Subject(groups: 3)).Reason);
        Assert.True(evaluator.Evaluate(Subject(groups: 2)).IsAllowed);
    }

    [Fact]
    public void グループの循環は止まり判定できる()
    {
        // 1 -> 2 -> 3 -> 1 の循環。
        var evaluator = Evaluator(new AccessRulesOptions { Allow = { GroupIds = [2] } }, (2, 1), (3, 2), (1, 3));
        Assert.True(evaluator.Evaluate(Subject(groups: 1)).IsAllowed);
        Assert.False(evaluator.Evaluate(Subject(groups: 7)).IsAllowed);
    }

    [Fact]
    public void 深さの上限を超えると拒否する()
    {
        // 直接所属 1 から 2, 3, 4 と 3 段上がる。
        var options = new AccessRulesOptions { Allow = { GroupIds = [4] }, MaxGroupDepth = 2 };
        var evaluator = Evaluator(options, (2, 1), (3, 2), (4, 3));
        var decision = evaluator.Evaluate(Subject(groups: 1));
        Assert.False(decision.IsAllowed);
        Assert.Equal(AccessReason.GroupLimitExceeded, decision.Reason);

        var enough = Evaluator(new AccessRulesOptions { Allow = { GroupIds = [4] }, MaxGroupDepth = 3 }, (2, 1), (3, 2), (4, 3));
        Assert.True(enough.Evaluate(Subject(groups: 1)).IsAllowed);
    }

    [Fact]
    public void 件数の上限を超えると拒否する()
    {
        var options = new AccessRulesOptions { Allow = { GroupIds = [1] }, MaxGroupCount = 2 };
        var evaluator = Evaluator(options, (11, 5), (12, 5), (13, 5));
        var decision = evaluator.Evaluate(Subject(groups: 5));
        Assert.Equal(AccessReason.GroupLimitExceeded, decision.Reason);
    }

    [Fact]
    public void 上限を超えても展開済みの範囲の拒否は拒否の理由を返す()
    {
        var options = new AccessRulesOptions { Deny = { GroupIds = [5] }, MaxGroupCount = 2 };
        var evaluator = Evaluator(options, (11, 5), (12, 5), (13, 5));
        Assert.Equal(AccessReason.DeniedGroup, evaluator.Evaluate(Subject(groups: 5)).Reason);
    }

    [Fact]
    public void 無効なグループは所属にも経路にもならない()
    {
        var hierarchy = new GroupHierarchy([new GroupEdge(2, 1), new GroupEdge(3, 2)], [2]);
        var evaluator = new AccessEvaluator(new AccessRulesOptions { Allow = { GroupIds = [3] } }, hierarchy);
        Assert.False(evaluator.Evaluate(Subject(groups: 1)).IsAllowed);
        var direct = new AccessEvaluator(new AccessRulesOptions { Allow = { GroupIds = [2] } }, hierarchy);
        Assert.False(direct.Evaluate(Subject(groups: 2)).IsAllowed);
    }

    [Fact]
    public void グループの規則がなければ入れ子を展開しない()
    {
        var evaluator = Evaluator(new AccessRulesOptions { Deny = { UserIds = [99] } }, (1, 1));
        Assert.False(evaluator.UsesGroups);
        Assert.True(evaluator.Evaluate(Subject(groups: 1)).IsAllowed);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void 正でないIDの設定は拒否する(int id)
    {
        var options = new AccessRulesOptions { Deny = { DeptIds = [id] } };
        Assert.NotEmpty(options.Validate());
        Assert.Throws<ArgumentException>(() => new AccessEvaluator(options));
    }

    [Fact]
    public void 上限の設定範囲を検証する()
    {
        Assert.NotEmpty(new AccessRulesOptions { MaxGroupDepth = 0 }.Validate());
        Assert.NotEmpty(new AccessRulesOptions { MaxGroupCount = 0 }.Validate());
        Assert.Empty(new AccessRulesOptions().Validate());
    }
}
