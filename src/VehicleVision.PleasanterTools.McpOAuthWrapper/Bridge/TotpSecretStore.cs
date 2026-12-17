namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// Users.SecretKey と EnableSecretKey の読み取り結果。秘密を持つため ToString で中身を出さない（ログへの混入を防ぐ）。
public sealed class TotpSecret(bool enabled, string? secretKey)
{
    public bool Enabled { get; } = enabled;
    public string? SecretKey { get; } = secretKey;
    public override string ToString() => "TotpSecret(Registered=" + (Enabled && !string.IsNullOrEmpty(SecretKey)) + ")";
}

public interface ITotpSecretStore
{
    // 利用者が見つからなければ null。SecretKey 列が無い DB（1.4 系の古い版など）では DbException が投げられる。
    Task<TotpSecret?> FindAsync(int tenantId, int userId, CancellationToken cancellationToken);
}

// SELECT だけを実行する。SecretKey を読む接続は CreateTotpReader（TotpConnectionString。未設定なら通常の読み取り接続）。
public sealed class PleasanterTotpSecretStore(IPleasanterConnectionFactory factory, RdsOptions options) : ITotpSecretStore
{
    public async Task<TotpSecret?> FindAsync(int tenantId, int userId, CancellationToken cancellationToken)
    {
        string Quote(string identifier) => options.Dbms.ToLowerInvariant() switch
        {
            "sqlserver" => $"[{identifier}]",
            "mysql" => $"`{identifier}`",
            _ => $"\"{identifier}\""
        };
        await using var connection = factory.CreateTotpReader();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Quote("EnableSecretKey")}, {Quote("SecretKey")} FROM {Quote("Users")} "
            + $"WHERE {Quote("TenantId")} = @tenant AND {Quote("UserId")} = @user";
        command.CommandTimeout = options.SqlCommandTimeOut;
        var tenant = command.CreateParameter(); tenant.ParameterName = "@tenant"; tenant.Value = tenantId;
        var user = command.CreateParameter(); user.ParameterName = "@user"; user.Value = userId;
        command.Parameters.Add(tenant); command.Parameters.Add(user);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        var enabled = !reader.IsDBNull(0) && Convert.ToBoolean(reader.GetValue(0));
        return new TotpSecret(enabled, reader.IsDBNull(1) ? null : reader.GetString(1));
    }
}
