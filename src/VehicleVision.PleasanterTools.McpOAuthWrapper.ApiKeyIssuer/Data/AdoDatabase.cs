using System.Data.Common;
using Microsoft.Data.SqlClient;
using MySqlConnector;
using Npgsql;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

/// <summary>接続の生成。SQL Server は、ラッパー本体と同じく暗号化を必須にする（Strict は維持）。</summary>
internal static class ConnectionFactory
{
    public static DbConnection Create(Dbms dbms, string connectionString) => dbms switch
    {
        Dbms.PostgreSql => new NpgsqlConnection(connectionString),
        Dbms.MySql => new MySqlConnection(connectionString),
        _ => CreateSqlServer(connectionString)
    };

    private static SqlConnection CreateSqlServer(string connectionString)
    {
        var builder = new SqlConnectionStringBuilder { ConnectionString = connectionString };
        if (builder.Encrypt != SqlConnectionEncryptOption.Strict)
        {
            builder.Encrypt = true;
        }

        return new SqlConnection { ConnectionString = builder.ConnectionString };
    }
}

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
            + $"{Q("LastLoginTime")}, {Q("UserSettings")} FROM {Q("Users")} WHERE {Q("TenantId")} = @tenant ORDER BY {Q("UserId")}";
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
                reader.IsDBNull(9) ? null : reader.GetString(9)));
        }

        return users;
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

/// <summary>
/// Users.ApiKey の更新（書き込み用の資格情報）。キーが空の行だけを、条件付きの UPDATE で 1 件ずつ更新する。
/// ほかの列・表は更新しない。キーはパラメーターで渡し、SQL・例外・ログに展開しない。
/// </summary>
public sealed class AdoApiKeyStore(Dbms dbms, string connectionString, int commandTimeoutSeconds = 60) : IApiKeyStore
{
    private string Q(string identifier) => DbmsNames.Quote(dbms, identifier);

    public async Task<bool> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken)
    {
        var sql = $"UPDATE {Q("Users")} SET {Q("ApiKey")} = @apiKey "
            + $"WHERE {Q("TenantId")} = @tenant AND {Q("UserId")} = @userId "
            + $"AND ({Q("ApiKey")} IS NULL OR {Q("ApiKey")} = '')";
        await using var connection = ConnectionFactory.Create(dbms, connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.CommandTimeout = commandTimeoutSeconds;
        AddParameter(command, "@apiKey", apiKey);
        AddParameter(command, "@tenant", tenantId);
        AddParameter(command, "@userId", userId);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    private static void AddParameter(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
