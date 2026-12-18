using System.Data.Common;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

/// <summary>Users とグループの読み取り（SELECT だけ）。識別子は固定値、値は必ずパラメーター。</summary>
public sealed class AdoUserDirectory(Dbms dbms, string connectionString, int commandTimeoutSeconds = 60) : IUserDirectory
{
    private string Q(string identifier) => DbmsNames.Quote(dbms, identifier);

    public async Task<IReadOnlyList<UserRow>> ReadUsersAsync(int tenantId, CancellationToken cancellationToken)
    {
        // API キーの値は取得せず、空かどうかだけを SQL で判定する。
        var sql = $"SELECT {Q("TenantId")}, {Q("UserId")}, {Q("DeptId")}, "
            + $"CASE WHEN {Q("ApiKey")} IS NULL OR {Q("ApiKey")} = '' THEN 0 ELSE 1 END, "
            + $"{Q("Disabled")}, {Q("Lockout")}, {Q("LoginExpirationLimit")}, {Q("LoginExpirationPeriod")}, "
            + $"{Q("LastLoginTime")}, {Q("UserSettings")}, {Q("AllowApi")}, {Q("TimeZone")} FROM {Q("Users")} WHERE {Q("TenantId")} = @tenant ORDER BY {Q("UserId")}";
        var users = new List<UserRow>();
        await using var connection = ConnectionFactory.Create(dbms, connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var reader = await ExecuteReaderAsync(connection, sql, tenantId, null, cancellationToken);
        DateTime? Date(int index) => reader.IsDBNull(index) ? null : reader.GetDateTime(index);
        while (await reader.ReadAsync(cancellationToken))
        {
            users.Add(new UserRow(
                Convert.ToInt32(reader.GetValue(0)),
                Convert.ToInt32(reader.GetValue(1)),
                reader.IsDBNull(2) ? 0 : Convert.ToInt32(reader.GetValue(2)),
                Convert.ToInt32(reader.GetValue(3)) != 0,
                Convert.ToBoolean(reader.GetValue(4)),
                Convert.ToBoolean(reader.GetValue(5)),
                Date(6),
                reader.IsDBNull(7) ? 0 : Convert.ToInt32(reader.GetValue(7)),
                Date(8),
                reader.IsDBNull(9) ? null : reader.GetString(9),
                !reader.IsDBNull(10) && Convert.ToBoolean(reader.GetValue(10)),
                reader.IsDBNull(11) ? null : reader.GetString(11)));
        }

        return users;
    }

    public async Task<TenantRow?> ReadTenantAsync(int tenantId, CancellationToken cancellationToken)
    {
        await using var connection = ConnectionFactory.Create(dbms, connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var reader = await ExecuteReaderAsync(connection,
            $"SELECT {Q("DisableApi")}, {Q("ContractSettings")}, {Q("ContractDeadline")} FROM {Q("Tenants")} WHERE {Q("TenantId")} = @tenant",
            tenantId, null, cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new TenantRow(
            !reader.IsDBNull(0) && Convert.ToBoolean(reader.GetValue(0)),
            reader.IsDBNull(1) ? null : reader.GetString(1),
            reader.IsDBNull(2) ? null : reader.GetDateTime(2));
    }

    public async Task<GroupDirectory> ReadGroupsAsync(int tenantId, CancellationToken cancellationToken)
    {
        await using var connection = ConnectionFactory.Create(dbms, connectionString);
        await connection.OpenAsync(cancellationToken);

        var disabled = new List<int>();
        await using (var reader = await ExecuteReaderAsync(connection,
            $"SELECT {Q("GroupId")}, {Q("Disabled")} FROM {Q("Groups")} WHERE {Q("TenantId")} = @tenant",
            tenantId, null, cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                if (Convert.ToBoolean(reader.GetValue(1)))
                {
                    disabled.Add(Convert.ToInt32(reader.GetValue(0)));
                }
            }
        }

        var edges = new List<GroupEdge>();
        await using (var reader = await ExecuteReaderAsync(connection,
            $"SELECT c.{Q("GroupId")}, c.{Q("ChildId")} FROM {Q("GroupChildren")} c "
            + $"INNER JOIN {Q("Groups")} g ON g.{Q("GroupId")} = c.{Q("GroupId")} WHERE g.{Q("TenantId")} = @tenant",
            tenantId, null, cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                edges.Add(new GroupEdge(Convert.ToInt32(reader.GetValue(0)), Convert.ToInt32(reader.GetValue(1))));
            }
        }

        // ChildGroup = true は、子グループの所属者を展開して持った行。本体はグループの CSV インポートではこの行を作らないため（#303）、直接所属の行だけを使う。
        var members = new List<(int, int, int)>();
        await using (var reader = await ExecuteReaderAsync(connection,
            $"SELECT m.{Q("GroupId")}, m.{Q("DeptId")}, m.{Q("UserId")} FROM {Q("GroupMembers")} m "
            + $"INNER JOIN {Q("Groups")} g ON g.{Q("GroupId")} = m.{Q("GroupId")} "
            + $"WHERE g.{Q("TenantId")} = @tenant AND m.{Q("ChildGroup")} = @childGroup",
            tenantId, false, cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                members.Add((Convert.ToInt32(reader.GetValue(0)),
                    reader.IsDBNull(1) ? 0 : Convert.ToInt32(reader.GetValue(1)),
                    reader.IsDBNull(2) ? 0 : Convert.ToInt32(reader.GetValue(2))));
            }
        }

        return new GroupDirectory(edges, disabled, members);
    }

    private async Task<DbDataReader> ExecuteReaderAsync(DbConnection connection, string sql, int tenantId,
        bool? childGroup, CancellationToken cancellationToken)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.CommandTimeout = commandTimeoutSeconds;
        AddParameter(command, "@tenant", tenantId);
        if (childGroup is { } flag)
        {
            AddParameter(command, "@childGroup", flag);
        }

        return await command.ExecuteReaderAsync(System.Data.CommandBehavior.Default, cancellationToken);
    }

    private static void AddParameter(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
