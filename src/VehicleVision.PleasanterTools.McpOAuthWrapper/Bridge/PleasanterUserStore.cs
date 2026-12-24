using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.SqlClient;
using MySqlConnector;
using Npgsql;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public sealed record PleasanterUser(int TenantId, int UserId, string LoginId,
    string ApiKey, bool Disabled, bool Lockout,
    DateTime? LoginExpirationLimit,
    int LoginExpirationPeriod, DateTime? LastLoginTime, int DeptId = 0)
{
    public bool? IsTenantManager { get; init; }

    public bool CanUseApi(DateTime now) => !Disabled && !Lockout
        && !Expired(LoginExpirationLimit, now)
        && !(LoginExpirationPeriod > 0 && LastLoginTime is { } last && last > new DateTime(1900, 1, 1)
             && last.AddDays(LoginExpirationPeriod) <= now);

    private static bool Expired(DateTime? value, DateTime now) =>
        value is { } expiry && expiry > new DateTime(1900, 1, 1) && expiry <= now;

    public bool VerifyApiKey(string apiKey) => !string.IsNullOrWhiteSpace(ApiKey)
        && CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(apiKey)),
            SHA256.HashData(Encoding.UTF8.GetBytes(ApiKey)));
}

public interface IPleasanterUserStore
{
    Task<PleasanterUser?> FindByApiKeyAsync(int tenantId, string apiKey, CancellationToken cancellationToken);
    Task<PleasanterUser?> FindByIdAsync(int tenantId, int userId, CancellationToken cancellationToken);
    Task<PleasanterUser?> FindByIdWithTenantManagerAsync(int tenantId, int userId, CancellationToken cancellationToken)
        => FindByIdAsync(tenantId, userId, cancellationToken);
    Task<PleasanterUser?> FindForAccessRulesAsync(int tenantId, int userId, bool readDept, bool readTenantManager,
        CancellationToken cancellationToken)
    {
        if (readDept)
        {
            throw new NotSupportedException("組織を使うアクセス条件には、利用者の組織を取得できるストアが必要です。");
        }
        return readTenantManager ? FindByIdWithTenantManagerAsync(tenantId, userId, cancellationToken)
            : FindByIdAsync(tenantId, userId, cancellationToken);
    }
}

public interface IPleasanterConnectionFactory
{
    DbConnection Create();
    // ID／パスワードモードが Password などを読む接続。PasswordConnectionString が未設定なら通常の読み取り接続を使う。
    DbConnection CreatePasswordReader() => Create();
    // TOTP の 2 段階目が SecretKey などを読む接続。TotpConnectionString が未設定なら通常の読み取り接続を使う。
    DbConnection CreateTotpReader() => Create();
    // パスキーログインが Passkeys を読む接続。PasskeyConnectionString が未設定なら通常の読み取り接続を使う。
    DbConnection CreatePasskeyReader() => Create();
}

public sealed class PleasanterConnectionFactory(RdsOptions options) : IPleasanterConnectionFactory
{
    public DbConnection Create() => Create(options.UserConnectionString);

    public DbConnection CreatePasswordReader() => Create(string.IsNullOrWhiteSpace(options.PasswordConnectionString)
        ? options.UserConnectionString : options.PasswordConnectionString);

    public DbConnection CreateTotpReader() => Create(string.IsNullOrWhiteSpace(options.TotpConnectionString)
        ? options.UserConnectionString : options.TotpConnectionString);

    public DbConnection CreatePasskeyReader() => Create(string.IsNullOrWhiteSpace(options.PasskeyConnectionString)
        ? options.UserConnectionString : options.PasskeyConnectionString);

    private DbConnection Create(string connectionString) => options.Dbms.ToLowerInvariant() switch
    {
        "postgresql" => new NpgsqlConnection(connectionString),
        "sqlserver" => CreateSqlServer(connectionString),
        "mysql" => new MySqlConnection(connectionString),
        _ => throw new InvalidOperationException("対応していない Dbms です。")
    };

    private static SqlConnection CreateSqlServer(string connectionString)
    {
        var builder = new SqlConnectionStringBuilder { ConnectionString = connectionString };
        // Strict の指定は維持し、それ以外は暗号化を必須にする。
        if (builder.Encrypt != SqlConnectionEncryptOption.Strict)
        {
            builder.Encrypt = true;
        }

        return new SqlConnection { ConnectionString = builder.ConnectionString };
    }
}

public sealed class PleasanterUserStore(IPleasanterConnectionFactory factory, RdsOptions options, BridgeOptions? bridge = null)
    : IPleasanterUserStore
{
    // 組織（DeptId）は、許可・拒否リストが組織かグループを使うときだけ読む（列の権限を足さずに済む）。
    private readonly bool readsDept = bridge?.ConnectionAccess.NeedsDeptColumn == true;

    public Task<PleasanterUser?> FindByApiKeyAsync(int tenantId, string apiKey, CancellationToken cancellationToken)
        => FindAsync(tenantId, "ApiKey", apiKey, cancellationToken);

    public Task<PleasanterUser?> FindByIdAsync(int tenantId, int userId, CancellationToken cancellationToken)
        => FindAsync(tenantId, "UserId", userId, cancellationToken);

    public Task<PleasanterUser?> FindByIdWithTenantManagerAsync(int tenantId, int userId, CancellationToken cancellationToken)
        => FindAsync(tenantId, "UserId", userId, cancellationToken, readTenantManager: true);

    public Task<PleasanterUser?> FindForAccessRulesAsync(int tenantId, int userId, bool readDept, bool readTenantManager,
        CancellationToken cancellationToken)
        => FindAsync(tenantId, "UserId", userId, cancellationToken, readTenantManager, readDept);

    private async Task<PleasanterUser?> FindAsync(int tenantId, string column, object value,
        CancellationToken cancellationToken, bool readTenantManager = false, bool readDeptForPolicy = false)
    {
        var readDept = readsDept || readDeptForPolicy;
        string Quote(string identifier) => options.Dbms.ToLowerInvariant() switch
        {
            "sqlserver" => $"[{identifier}]",
            "mysql" => $"`{identifier}`",
            _ => $"\"{identifier}\""
        };
        var columns = new List<string> { "TenantId", "UserId", "LoginId", "ApiKey", "Disabled", "Lockout",
            "LoginExpirationLimit", "LoginExpirationPeriod", "LastLoginTime" };
        if (readDept)
        {
            columns.Add("DeptId");
        }
        var tenantManagerOrdinal = columns.Count;
        if (readTenantManager)
        {
            columns.Add("TenantManager");
        }

        await using var connection = factory.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        // 識別子は固定値、利用者の入力は必ずパラメーター。SELECT のみ実行する。
        command.CommandText = $"SELECT {string.Join(", ", columns.Select(Quote))} FROM {Quote("Users")} "
            + $"WHERE {Quote("TenantId")} = @tenant AND {Quote(column)} = @value";
        command.CommandTimeout = options.SqlCommandTimeOut;
        var tenant = command.CreateParameter(); tenant.ParameterName = "@tenant"; tenant.Value = tenantId;
        var input = command.CreateParameter(); input.ParameterName = "@value"; input.Value = value;
        command.Parameters.Add(tenant); command.Parameters.Add(input);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        DateTime? Date(int index) => reader.IsDBNull(index) ? null : reader.GetDateTime(index);
        var user = new PleasanterUser(Convert.ToInt32(reader.GetValue(0)), Convert.ToInt32(reader.GetValue(1)),
            reader.GetString(2), reader.IsDBNull(3) ? "" : reader.GetString(3),
            Convert.ToBoolean(reader.GetValue(4)), Convert.ToBoolean(reader.GetValue(5)), Date(6),
            Convert.ToInt32(reader.GetValue(7)), Date(8), readDept && !reader.IsDBNull(9) ? Convert.ToInt32(reader.GetValue(9)) : 0)
        {
            IsTenantManager = readTenantManager && !reader.IsDBNull(tenantManagerOrdinal)
                ? Convert.ToBoolean(reader.GetValue(tenantManagerOrdinal))
                : null
        };
        // 同じテナントでAPI キーが一意でないときは曖昧な認証をしない。
        return await reader.ReadAsync(cancellationToken) ? null : user;
    }
}
