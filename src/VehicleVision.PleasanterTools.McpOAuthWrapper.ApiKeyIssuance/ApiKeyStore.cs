using System.Data.Common;
using Microsoft.Data.SqlClient;
using MySqlConnector;
using Npgsql;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

/// <summary>接続の生成。SQL Server は、ラッパー本体と同じく暗号化を必須にする（Strict は維持）。</summary>
public static class ConnectionFactory
{
    public static DbConnection Create(Dbms dbms, string connectionString) => dbms switch
    {
        Dbms.PostgreSql => new NpgsqlConnection(connectionString),
        Dbms.MySql => new MySqlConnection(connectionString),
        _ => CreateSqlServer(connectionString)
    };

    /// <summary>証左に残す接続先。ホスト・ポートと DB 名だけで、資格情報は含めない。解釈できなければ "(unparsable)"。</summary>
    public static string Target(Dbms dbms, string connectionString)
    {
        try
        {
            switch (dbms)
            {
                case Dbms.SqlServer:
                    var s = new SqlConnectionStringBuilder(connectionString);
                    return $"{s.DataSource}/{s.InitialCatalog}";
                case Dbms.PostgreSql:
                    var p = new NpgsqlConnectionStringBuilder(connectionString);
                    return $"{p.Host}:{p.Port}/{p.Database}";
                default:
                    var m = new MySqlConnectionStringBuilder(connectionString);
                    return $"{m.Server}:{m.Port}/{m.Database}";
            }
        }
        catch (Exception e) when (e is ArgumentException or FormatException or KeyNotFoundException or InvalidOperationException)
        {
            return "(unparsable)";
        }
    }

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

/// <summary>対象の行のキーの状態。</summary>
public enum KeyState
{
    /// <summary>行がない。</summary>
    NotFound,

    /// <summary>キーが空（NULL または空文字）。</summary>
    Empty,

    /// <summary>キーがある。</summary>
    Present
}

/// <summary>書き込み用の資格情報で動く部分。書くのは Users.ApiKey と Users.UpdatedTime だけ。</summary>
public interface IApiKeyStore
{
    /// <summary>対象の行のキーが空かを読む（キーの値は読まない）。</summary>
    Task<KeyState> ProbeAsync(int tenantId, int userId, CancellationToken cancellationToken);

    /// <summary>同じキーの値を持つ利用者がいるか。</summary>
    Task<bool> KeyExistsAsync(string apiKey, CancellationToken cancellationToken);

    /// <summary>ApiKey が空の行だけを更新し、更新した行数を返す（1 なら発行した）。</summary>
    Task<int> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken);
}

/// <summary>
/// 書き込みの SQL の唯一の置き場所（一括発行ツール＝特例 2(a) とラッパーのログイン中の自動発行＝特例 2(c) が使う）。
/// 実行する SQL は次の 3 つだけ（識別子は固定。値は必ずパラメーター。キーは SQL・例外・ログに展開しない）。
/// 1) 対象の行のキーが空かの SELECT、2) 同じキーの値の有無の SELECT、
/// 3) Users.ApiKey と Users.UpdatedTime（DB の現在時刻。式は本体の Sqls.CurrentDateTime と同じ）だけを、キーが空の行だけ書く UPDATE（主キーで 1 行）。
/// 同じキーの有無は UPDATE の外で確かめる。UPDATE の中で同じ表を副問合せで読むと、MySQL では表全体を走査してロックし、
/// 並行した更新でデッドロックになり、本体のほかの更新も止めるため（McpServer の CI の MySQL で実際に起きた）。
/// </summary>
public sealed class AdoApiKeyStore(Dbms dbms, string connectionString, int commandTimeoutSeconds = 15, string? schemaName = null) : IApiKeyStore
{
    private readonly string? schema = string.IsNullOrWhiteSpace(schemaName)
        ? null
        : DbmsNames.IsValidSchemaName(schemaName.Trim()) ? schemaName.Trim() : throw new ArgumentException("The schema name is invalid.", nameof(schemaName));

    private string Q(string identifier) => DbmsNames.Quote(dbms, identifier);

    private string Users => schema is null ? Q("Users") : $"{Q(schema)}.{Q("Users")}";

    internal string ProbeSql => $"SELECT CASE WHEN {Q("ApiKey")} IS NULL OR {Q("ApiKey")} = '' THEN 0 ELSE 1 END FROM {Users} "
        + $"WHERE {Q("TenantId")} = @tenantId AND {Q("UserId")} = @userId";

    internal string KeyExistsSql => $"SELECT COUNT(*) FROM {Users} WHERE {Q("ApiKey")} = @apiKey";

    internal string IssueSql => $"UPDATE {Users} SET {Q("ApiKey")} = @apiKey, {Q("UpdatedTime")} = {DbmsNames.CurrentDateTime(dbms)} "
        + $"WHERE {Q("TenantId")} = @tenantId AND {Q("UserId")} = @userId "
        + $"AND ({Q("ApiKey")} IS NULL OR {Q("ApiKey")} = '')";

    public async Task<KeyState> ProbeAsync(int tenantId, int userId, CancellationToken cancellationToken)
    {
        await using var connection = ConnectionFactory.Create(dbms, connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = Command(connection, ProbeSql);
        AddParameter(command, "@tenantId", tenantId);
        AddParameter(command, "@userId", userId);
        var value = await command.ExecuteScalarAsync(cancellationToken);
        return value is null or DBNull ? KeyState.NotFound
            : Convert.ToInt32(value, System.Globalization.CultureInfo.InvariantCulture) == 0 ? KeyState.Empty : KeyState.Present;
    }

    public async Task<bool> KeyExistsAsync(string apiKey, CancellationToken cancellationToken)
    {
        await using var connection = ConnectionFactory.Create(dbms, connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = Command(connection, KeyExistsSql);
        AddParameter(command, "@apiKey", apiKey);
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), System.Globalization.CultureInfo.InvariantCulture) > 0;
    }

    public async Task<int> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken)
    {
        await using var connection = ConnectionFactory.Create(dbms, connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = Command(connection, IssueSql);
        AddParameter(command, "@apiKey", apiKey);
        AddParameter(command, "@tenantId", tenantId);
        AddParameter(command, "@userId", userId);
        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private DbCommand Command(DbConnection connection, string sql)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.CommandTimeout = commandTimeoutSeconds;
        return command;
    }

    private static void AddParameter(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
