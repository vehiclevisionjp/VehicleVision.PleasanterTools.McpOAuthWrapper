namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// IdP 連携モードが Users を引く結果。API キーやパスワードのハッシュは含めない。
public sealed record IdentityRow(int TenantId, int UserId, string LoginId, string? UserSettings);

public interface IPleasanterIdentityStore
{
    // 列（LoginId または ScimExternalId）が値に一致する行を 1 件だけ返す。0 件・2 件以上（曖昧）は null。
    // DB が返した行も、取得後に C# 側で確かめ直す（caseInsensitive が true なら OrdinalIgnoreCase、false なら Ordinal の完全一致）。
    // DB の照合順序が同一視する別の綴り（アクセント・末尾の空白など）の行は、一致から外す。確かめ直した後に 2 件以上残れば曖昧として null。
    Task<IdentityRow?> FindAsync(int tenantId, string column, string value, bool caseInsensitive, CancellationToken cancellationToken);

    // FindAsync と同じ照合で、一致した行を 2 件まで返す。0 件と曖昧を区別する必要がある呼び出し（#461）が使う。
    Task<IReadOnlyList<IdentityRow>> FindMatchesAsync(int tenantId, string column, string value, bool caseInsensitive, CancellationToken cancellationToken);

    // 対応表（UserMappings。#430）の UserId の行を返す。テナントに無ければ null。
    Task<IdentityRow?> FindByUserIdAsync(int tenantId, int userId, CancellationToken cancellationToken);
}

public sealed class PleasanterIdentityStore(IPleasanterConnectionFactory factory, RdsOptions options) : IPleasanterIdentityStore
{
    public async Task<IdentityRow?> FindAsync(int tenantId, string column, string value, bool caseInsensitive, CancellationToken cancellationToken)
    {
        var rows = await FindMatchesAsync(tenantId, column, value, caseInsensitive, cancellationToken);
        return rows.Count == 1 ? rows[0] : null;
    }

    public async Task<IReadOnlyList<IdentityRow>> FindMatchesAsync(int tenantId, string column, string value, bool caseInsensitive, CancellationToken cancellationToken)
    {
        // 識別子は固定の 2 つだけを許す。入力は必ずパラメーター。SELECT だけを実行する。
        if (column is not (IdpMatchOptions.LoginIdColumn or IdpMatchOptions.ScimExternalIdColumn))
        {
            throw new ArgumentException("対応していない列です。", nameof(column));
        }

        await using var connection = factory.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        var where = caseInsensitive ? $"lower({Quote(column)}) = lower(@value)" : $"{Quote(column)} = @value";
        command.CommandText = $"SELECT {Quote("TenantId")}, {Quote("UserId")}, {Quote("LoginId")}, {Quote("UserSettings")}, {Quote(column)} FROM {Quote("Users")} "
            + $"WHERE {Quote("TenantId")} = @tenant AND {where}";
        command.CommandTimeout = options.SqlCommandTimeOut;
        var tenant = command.CreateParameter(); tenant.ParameterName = "@tenant"; tenant.Value = tenantId;
        var input = command.CreateParameter(); input.ParameterName = "@value"; input.Value = value;
        command.Parameters.Add(tenant); command.Parameters.Add(input);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var found = new List<IdentityRow>();
        while (await reader.ReadAsync(cancellationToken))
        {
            // DB の照合順序は、アクセント・末尾の空白・全角半角などの違いを同一視することがある。
            // 取得した値を C# 側で確かめ直し、一致しない行は DB が返しても数えない（0 件と同じ扱い）。
            var stored = reader.IsDBNull(4) ? "" : reader.GetString(4);
            var comparison = caseInsensitive ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (!string.Equals(stored, value, comparison))
            {
                continue;
            }

            found.Add(new IdentityRow(Convert.ToInt32(reader.GetValue(0)), Convert.ToInt32(reader.GetValue(1)), reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3)));
            if (found.Count > 1)
            {
                break;
            }
        }

        return found;
    }

    public async Task<IdentityRow?> FindByUserIdAsync(int tenantId, int userId, CancellationToken cancellationToken)
    {
        await using var connection = factory.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Quote("TenantId")}, {Quote("UserId")}, {Quote("LoginId")}, {Quote("UserSettings")} FROM {Quote("Users")} "
            + $"WHERE {Quote("TenantId")} = @tenant AND {Quote("UserId")} = @user";
        command.CommandTimeout = options.SqlCommandTimeOut;
        var tenant = command.CreateParameter(); tenant.ParameterName = "@tenant"; tenant.Value = tenantId;
        var user = command.CreateParameter(); user.ParameterName = "@user"; user.Value = userId;
        command.Parameters.Add(tenant); command.Parameters.Add(user);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new IdentityRow(Convert.ToInt32(reader.GetValue(0)), Convert.ToInt32(reader.GetValue(1)), reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3))
            : null;
    }

    private string Quote(string identifier) => options.Dbms.ToLowerInvariant() switch
    {
        "sqlserver" => $"[{identifier}]",
        "mysql" => $"`{identifier}`",
        _ => $"\"{identifier}\""
    };
}
