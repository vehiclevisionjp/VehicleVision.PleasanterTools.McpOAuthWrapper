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

/// <summary>書き込み用の資格情報で動く部分。更新するのは Users.ApiKey だけ。</summary>
public interface IApiKeyStore
{
    /// <summary>
    /// ApiKey が空の行だけを更新する。更新したら true、すでにキーがある（または行がない）ときは false。
    /// </summary>
    Task<bool> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken);
}

/// <summary>
/// Users.ApiKey の更新（書き込み用の資格情報）。キーが空の行だけを、条件付きの UPDATE で 1 件ずつ更新する。
/// ほかの列・表は更新しない。キーはパラメーターで渡し、SQL・例外・ログに展開しない。
/// 一括発行ツール（特例 2(a)）とラッパーのログイン中の自動発行（特例 2(c)）が使う、書き込みの SQL の唯一の置き場所。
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
