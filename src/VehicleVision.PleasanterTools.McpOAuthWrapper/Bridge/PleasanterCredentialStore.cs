namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// ID／パスワードモードが読む、認証に直結する列。ハッシュを持つため ToString で中身を出さない（ログへの混入を防ぐ）。
public sealed class PasswordCredential(int tenantId, int userId, string loginId, string passwordHash,
    DateTime? passwordExpirationTime, string? userSettings)
{
    public int TenantId { get; } = tenantId;
    public int UserId { get; } = userId;
    public string LoginId { get; } = loginId;
    // 本体と同じ方式（SHA-512、16 進小文字）のハッシュ。LDAP だけのときは読まず、空。
    public string PasswordHash { get; } = passwordHash;
    public DateTime? PasswordExpirationTime { get; } = passwordExpirationTime;
    public string? UserSettings { get; } = userSettings;

    public bool PasswordExpired(DateTime now) => PasswordExpirationTime is { } time && time > new DateTime(1900, 1, 1)
        && time < new DateTime(9000, 1, 1) && time <= now;

    public bool ApiDisabled => IsApiDisabled(UserSettings);

    // Users.UserSettings の JSON の DisableApi が true の利用者。読めない設定は安全側で禁止として扱う。
    internal static bool IsApiDisabled(string? userSettings)
    {
        if (string.IsNullOrWhiteSpace(userSettings))
        {
            return false;
        }

        try
        {
            using var document = System.Text.Json.JsonDocument.Parse(userSettings);
            if (document.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object)
            {
                return true;
            }

            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (string.Equals(property.Name, "DisableApi", StringComparison.OrdinalIgnoreCase))
                {
                    return property.Value.ValueKind == System.Text.Json.JsonValueKind.True;
                }
            }

            return false;
        }
        catch (System.Text.Json.JsonException)
        {
            return true;
        }
    }

    public override string ToString() => $"PasswordCredential(UserId={UserId})";
}

public interface IPleasanterCredentialStore
{
    // ログイン ID（大文字小文字を区別しない完全一致）で 1 件だけ引く。複数一致は曖昧なので null。readPassword が false なら Password 列を読まない。
    Task<PasswordCredential?> FindByLoginIdAsync(int tenantId, string loginId, bool readPassword, CancellationToken cancellationToken);
}

public sealed class PleasanterCredentialStore(IPleasanterConnectionFactory factory, RdsOptions options) : IPleasanterCredentialStore
{
    public async Task<PasswordCredential?> FindByLoginIdAsync(int tenantId, string loginId, bool readPassword, CancellationToken cancellationToken)
    {
        string Quote(string identifier) => options.Dbms.ToLowerInvariant() switch
        {
            "sqlserver" => $"[{identifier}]",
            "mysql" => $"`{identifier}`",
            _ => $"\"{identifier}\""
        };
        // 識別子は固定値、入力は必ずパラメーター。SELECT だけを実行する。LDAP だけのときは Password 列を選ばない。
        var columns = new List<string> { "TenantId", "UserId", "LoginId", "PasswordExpirationTime", "UserSettings" };
        if (readPassword)
        {
            columns.Add("Password");
        }

        await using var connection = factory.CreatePasswordReader();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {string.Join(", ", columns.Select(Quote))} FROM {Quote("Users")} "
            + $"WHERE {Quote("TenantId")} = @tenant AND lower({Quote("LoginId")}) = lower(@login)";
        command.CommandTimeout = options.SqlCommandTimeOut;
        var tenant = command.CreateParameter(); tenant.ParameterName = "@tenant"; tenant.Value = tenantId;
        var login = command.CreateParameter(); login.ParameterName = "@login"; login.Value = loginId;
        command.Parameters.Add(tenant); command.Parameters.Add(login);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        PasswordCredential? found = null;
        while (await reader.ReadAsync(cancellationToken))
        {
            // DB の照合順序が同一視する別の綴り（アクセント・末尾の空白など）の行は、C# 側で確かめ直して外す。
            if (!string.Equals(reader.GetString(2), loginId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            // 大文字小文字だけが違う行が複数あるときは、曖昧な認証をしない。
            if (found is not null)
            {
                return null;
            }

            DateTime? expiration = reader.IsDBNull(3) ? null : reader.GetDateTime(3);
            var hash = readPassword && !reader.IsDBNull(5) ? reader.GetString(5) : "";
            found = new PasswordCredential(Convert.ToInt32(reader.GetValue(0)), Convert.ToInt32(reader.GetValue(1)),
                reader.GetString(2), hash, expiration, reader.IsDBNull(4) ? null : reader.GetString(4));
        }

        return found;
    }
}
