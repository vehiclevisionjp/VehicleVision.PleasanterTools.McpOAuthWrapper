using System.Collections.Concurrent;
using System.Data.Common;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>許可・拒否リストの判定結果。Party は拒否した対象（login = ログインした本人、owner = 操作する主体の共通アカウント）。</summary>
public readonly record struct AccessCheckResult(bool IsAllowed, string Party, AccessReason Reason)
{
    public static AccessCheckResult Allowed { get; } = new(true, "-", AccessReason.AllowedNoAllowRules);
}

/// <summary>許可・拒否リストの判定。接続時（同意の前・コードの発行・トークンの更新）と MCP 通信のたびに呼ぶ。</summary>
public interface IAccessGate
{
    /// <summary>規則が設定されているか。false のときは判定のための読み取りを行わない。</summary>
    bool IsActive { get; }

    /// <summary>
    /// ログインした本人と、操作する主体（API キーの所有者。本人と同じなら 1 人だけ）の両方を判定する。
    /// どちらかが拒否なら拒否。判定できない（DB を読めない）ときは例外を投げ、通さない。
    /// </summary>
    Task<AccessCheckResult> CheckAsync(PleasanterUser login, PleasanterUser owner, CancellationToken cancellationToken);
}

/// <summary>グループの所属の読み取り（SELECT だけ）。</summary>
public interface IPleasanterGroupStore
{
    /// <summary>利用者と、その組織が直接所属するグループ（ChildGroup = false の行）。</summary>
    Task<IReadOnlyCollection<int>> ReadDirectGroupIdsAsync(int tenantId, int userId, int deptId, CancellationToken cancellationToken);

    /// <summary>テナント内のグループの親子関係（GroupChildren）と、無効なグループ。</summary>
    Task<GroupHierarchy> ReadHierarchyAsync(int tenantId, CancellationToken cancellationToken);
}

public sealed class PleasanterGroupStore(IPleasanterConnectionFactory factory, RdsOptions options) : IPleasanterGroupStore
{
    private string Quote(string identifier) => options.Dbms.ToLowerInvariant() switch
    {
        "sqlserver" => $"[{identifier}]",
        "mysql" => $"`{identifier}`",
        _ => $"\"{identifier}\""
    };

    public async Task<IReadOnlyCollection<int>> ReadDirectGroupIdsAsync(int tenantId, int userId, int deptId, CancellationToken cancellationToken)
    {
        // ChildGroup = true は、子グループの所属者を展開して持った行（本体が更新し、遅れうる）。使わず、親子関係から自分で展開する。
        // 識別子は固定値、値は必ずパラメーター。組織が 0（所属なし）のときは組織の条件を付けない。
        var sql = $"SELECT DISTINCT m.{Quote("GroupId")} FROM {Quote("GroupMembers")} m "
            + $"INNER JOIN {Quote("Groups")} g ON g.{Quote("GroupId")} = m.{Quote("GroupId")} "
            + $"WHERE g.{Quote("TenantId")} = @tenant AND m.{Quote("ChildGroup")} = @childGroup "
            + (deptId > 0
                ? $"AND (m.{Quote("UserId")} = @user OR m.{Quote("DeptId")} = @dept)"
                : $"AND m.{Quote("UserId")} = @user");
        await using var connection = factory.Create();
        await connection.OpenAsync(cancellationToken);
        var ids = new List<int>();
        await using var command = Command(connection, sql, ("@tenant", tenantId), ("@childGroup", false), ("@user", userId));
        if (deptId > 0)
        {
            Add(command, "@dept", deptId);
        }

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            ids.Add(Convert.ToInt32(reader.GetValue(0)));
        }

        return ids;
    }

    public async Task<GroupHierarchy> ReadHierarchyAsync(int tenantId, CancellationToken cancellationToken)
    {
        await using var connection = factory.Create();
        await connection.OpenAsync(cancellationToken);
        var edges = new List<GroupEdge>();
        await using (var command = Command(connection,
            $"SELECT c.{Quote("GroupId")}, c.{Quote("ChildId")} FROM {Quote("GroupChildren")} c "
            + $"INNER JOIN {Quote("Groups")} g ON g.{Quote("GroupId")} = c.{Quote("GroupId")} WHERE g.{Quote("TenantId")} = @tenant",
            ("@tenant", tenantId)))
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                edges.Add(new GroupEdge(Convert.ToInt32(reader.GetValue(0)), Convert.ToInt32(reader.GetValue(1))));
            }
        }

        var disabled = new List<int>();
        await using (var command = Command(connection,
            $"SELECT {Quote("GroupId")} FROM {Quote("Groups")} WHERE {Quote("TenantId")} = @tenant AND {Quote("Disabled")} = @disabled",
            ("@tenant", tenantId), ("@disabled", true)))
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                disabled.Add(Convert.ToInt32(reader.GetValue(0)));
            }
        }

        return new GroupHierarchy(edges, disabled);
    }

    private DbCommand Command(DbConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.CommandTimeout = options.SqlCommandTimeOut;
        foreach (var (name, value) in parameters)
        {
            Add(command, name, value);
        }

        return command;
    }

    private static void Add(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}

/// <summary>
/// 許可・拒否リストの判定（#213）。評価の部品（AccessEvaluator）に、DB から読んだ所属を渡す。
/// 規則がなければ何も読まず許可する。グループの規則があるときだけグループを読む。
/// グループの所属は秘密ではないため、CacheSeconds が 0 より大きいときに限り短時間だけ保持できる（既定は保持しない）。
/// API キーとパスワードは扱わない。
/// </summary>
public sealed class AccessGate(BridgeOptions options, IPleasanterGroupStore groups, TimeProvider? clock = null) : IAccessGate
{
    // 保持する利用者の数の上限。超えたら全部捨てる（メモリの暴走を避ける）。
    private const int MaxCachedUsers = 20000;

    private readonly BridgeAccessRulesOptions rules = options.AccessRules;
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly ConcurrentDictionary<(int User, int Dept), (DateTimeOffset Expires, IReadOnlyCollection<int> Groups)> directCache = new();
    private readonly object hierarchyLock = new();
    private (DateTimeOffset Expires, GroupHierarchy Hierarchy)? hierarchyCache;

    public bool IsActive => rules.HasRules;

    public async Task<AccessCheckResult> CheckAsync(PleasanterUser login, PleasanterUser owner, CancellationToken cancellationToken)
    {
        if (!IsActive)
        {
            return AccessCheckResult.Allowed;
        }

        var result = await EvaluateAsync(login, cancellationToken);
        if (!result.IsAllowed)
        {
            return new AccessCheckResult(false, "login", result.Reason);
        }

        if (owner.UserId != login.UserId)
        {
            result = await EvaluateAsync(owner, cancellationToken);
            if (!result.IsAllowed)
            {
                return new AccessCheckResult(false, "owner", result.Reason);
            }
        }

        return new AccessCheckResult(true, "-", result.Reason);
    }

    private async Task<AccessDecision> EvaluateAsync(PleasanterUser user, CancellationToken cancellationToken)
    {
        GroupHierarchy? hierarchy = null;
        IReadOnlyCollection<int> direct = [];
        if (rules.UsesGroups)
        {
            hierarchy = await HierarchyAsync(user.TenantId, cancellationToken);
            direct = await DirectAsync(user, cancellationToken);
        }

        return new AccessEvaluator(rules, hierarchy).Evaluate(new AccessSubject(user.TenantId, user.UserId, user.DeptId, direct));
    }

    private async Task<IReadOnlyCollection<int>> DirectAsync(PleasanterUser user, CancellationToken cancellationToken)
    {
        var ttl = TimeSpan.FromSeconds(rules.CacheSeconds);
        var key = (user.UserId, user.DeptId);
        var now = time.GetUtcNow();
        if (ttl > TimeSpan.Zero && directCache.TryGetValue(key, out var hit) && hit.Expires > now)
        {
            return hit.Groups;
        }

        var ids = await groups.ReadDirectGroupIdsAsync(user.TenantId, user.UserId, user.DeptId, cancellationToken);
        if (ttl > TimeSpan.Zero)
        {
            if (directCache.Count >= MaxCachedUsers)
            {
                directCache.Clear();
            }

            directCache[key] = (now + ttl, ids);
        }

        return ids;
    }

    private async Task<GroupHierarchy> HierarchyAsync(int tenantId, CancellationToken cancellationToken)
    {
        var ttl = TimeSpan.FromSeconds(rules.CacheSeconds);
        var now = time.GetUtcNow();
        if (ttl > TimeSpan.Zero)
        {
            lock (hierarchyLock)
            {
                if (hierarchyCache is { } hit && hit.Expires > now)
                {
                    return hit.Hierarchy;
                }
            }
        }

        var hierarchy = await groups.ReadHierarchyAsync(tenantId, cancellationToken);
        if (ttl > TimeSpan.Zero)
        {
            lock (hierarchyLock)
            {
                hierarchyCache = (now + ttl, hierarchy);
            }
        }

        return hierarchy;
    }
}
