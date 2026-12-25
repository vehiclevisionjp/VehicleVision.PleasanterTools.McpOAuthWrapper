using System.Data.Common;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// テナントの許可 IP アドレス（本体の Tenants.ContractSettings の AllowIpAddresses）。すべてのログインの方式と、ログイン後の要求で確かめる（#450）。
// 本体（1.5.11.1）の判定と同じ結果になるように、条件だけをラッパーの側で組み立てる。
// 一覧が空なら制限しない。除外する利用者でなければ、接続元が一覧のどれかに入っているときだけ通す。
internal static class ContractIpRules
{
    private static readonly JsonDocumentOptions Lenient = new() { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip };

    // 本体は読めない ContractSettings を既定の設定（制限なし）として扱う。null の要素は、何にも一致しない項目として残す。
    internal static IReadOnlyList<string?> ReadAllowList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        try
        {
            using var document = JsonDocument.Parse(json, Lenient);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return [];
            }

            List<string?> list = [];
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (!property.Name.Equals("AllowIpAddresses", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (property.Value.ValueKind == JsonValueKind.Null)
                {
                    list = [];
                    continue;
                }

                if (property.Value.ValueKind != JsonValueKind.Array)
                {
                    return [];
                }

                list = [];
                foreach (var element in property.Value.EnumerateArray())
                {
                    if (element.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                    {
                        return [];
                    }

                    list.Add(element.ValueKind == JsonValueKind.Null ? null : element.ToString());
                }
            }

            return list;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    internal static bool Contains(IReadOnlyList<string?> allowList, IPAddress? source)
    {
        if (source is null)
        {
            return false;
        }

        var address = source.IsIPv4MappedToIPv6 ? source.MapToIPv4() : source;
        return allowList.Any(entry => TryParseRange(entry, out var network) && network.Contains(address));
    }

    // IPv4 は 10 進の 4 組だけ、IPv6 も書ける。/n が範囲の外なら 1 アドレス。読めない項目は何にも一致しない（一覧は空にしない）。
    internal static bool TryParseRange(string? text, out IPNetwork network)
    {
        network = default;
        var parts = (text ?? "").Trim().Split('/');
        if (parts.Length > 2 || parts[0].Length == 0 || parts[0].Contains('%'))
        {
            return false;
        }

        IPAddress? address;
        if (parts[0].Contains(':'))
        {
            if (!IPAddress.TryParse(parts[0], out address) || address.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }
        }
        else
        {
            var octets = parts[0].Split('.');
            var bytes = new byte[4];
            if (octets.Length != 4)
            {
                return false;
            }

            for (var i = 0; i < 4; i++)
            {
                if (octets[i].Length > 3 || !byte.TryParse(octets[i], NumberStyles.None, CultureInfo.InvariantCulture, out bytes[i]))
                {
                    return false;
                }
            }

            address = new IPAddress(bytes);
        }

        var max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = max;
        if (parts.Length == 2)
        {
            if (!int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out prefix))
            {
                return false;
            }

            if (prefix < 1 || prefix > max)
            {
                prefix = max;
            }
        }

        // ホスト部が 0 でない書き方（192.168.1.10/24 など）は、TryParse がネットワークの番地へ丸める。
        return IPNetwork.TryParse($"{address}/{prefix}", out network);
    }
}

// 判定の結果。Unavailable は DB から読めなかった場合で、通さない。
public enum ContractIpVerdict
{
    Allowed,
    Denied,
    Unavailable
}

// 利用者と接続元を、テナントの許可 IP アドレスに照らす。SELECT だけを実行する。
public sealed class ContractIpRestriction(BridgeOptions options, RdsOptions rds, IPleasanterConnectionFactory factory,
    IPleasanterUserStore users, ILogger<ContractIpRestriction> logger)
{
    // 接続元は、信頼するプロキシの設定を反映した RemoteIpAddress を渡すこと（要求のヘッダーは読まない）。
    public async Task<ContractIpVerdict> CheckAsync(int userId, IPAddress? source, string point, CancellationToken cancellationToken)
    {
        try
        {
            if (await IsAllowedAsync(userId, source, cancellationToken))
            {
                return ContractIpVerdict.Allowed;
            }
        }
        catch (DbException ex)
        {
            // 例外の本文は出さない。接続の権限不足（Tenants の読み取り）が主な原因。
            logger.LogError("テナントの許可 IP アドレスを確認できないため拒否しました（地点 {Point}、{Type}）。Tenants の TenantId・ContractSettings の読み取り権限（除外する組織・グループを指定した場合は、その表の権限も）を確認してください。",
                point, ex.GetType().Name);
            return ContractIpVerdict.Unavailable;
        }

        logger.LogInformation("テナントの許可 IP アドレスの外のため拒否しました（地点 {Point}、UserId {UserId}、接続元 {Ip}）。", point, userId, source);
        return ContractIpVerdict.Denied;
    }

    public async Task<bool> IsAllowedAsync(int userId, IPAddress? source, CancellationToken cancellationToken)
    {
        var allowList = ContractIpRules.ReadAllowList(await ReadContractSettingsAsync(cancellationToken));
        return allowList.Count == 0
            || ContractIpRules.Contains(allowList, source)
            || await IsExcludedAsync(userId, cancellationToken);
    }

    // 本体の Security.json の IpRestrictionExcludeMembers に当たる設定（User{ID}・Dept{ID}・Group{ID}）。
    private async Task<bool> IsExcludedAsync(int userId, CancellationToken cancellationToken)
    {
        // PasskeyLogin の下の指定は、パスキーだけで確かめていた版からの設定。同じ意味で合わせて使う。
        var members = options.IpRestrictionExcludeMembers.Concat(options.PasskeyLogin.IpRestrictionExcludeMembers)
            .ToHashSet(StringComparer.Ordinal);
        if (members.Contains("User" + userId.ToString(CultureInfo.InvariantCulture)))
        {
            return true;
        }

        var usesGroups = members.Any(m => m.StartsWith("Group", StringComparison.Ordinal));
        if (!usesGroups && !members.Any(m => m.StartsWith("Dept", StringComparison.Ordinal)))
        {
            return false;
        }

        // 所属の組織は、組織かグループの指定があるときだけ読む（列の権限を足さずに済む）。
        var user = await users.FindForAccessRulesAsync(options.TenantId, userId, readDept: true, readTenantManager: false, cancellationToken);
        if (user is null)
        {
            return false;
        }

        await using var connection = factory.Create();
        await connection.OpenAsync(cancellationToken);

        // 本体は、存在して無効でない組織だけを所属として扱う。
        var dept = 0;
        if (user.DeptId > 0)
        {
            await using var command = Command(connection,
                $"SELECT {Quote("DeptId")} FROM {Quote("Depts")} WHERE {Quote("TenantId")} = @tenant "
                + $"AND {Quote("DeptId")} = @dept AND {Quote("Disabled")} = @disabled",
                ("@tenant", options.TenantId), ("@dept", user.DeptId), ("@disabled", false));
            if (await command.ExecuteScalarAsync(cancellationToken) is not null)
            {
                dept = user.DeptId;
            }
        }

        if (dept > 0 && members.Contains("Dept" + dept.ToString(CultureInfo.InvariantCulture)))
        {
            return true;
        }

        if (!usesGroups)
        {
            return false;
        }

        // 本体は GroupMembers の行をそのまま見る（子グループから展開した ChildGroup の行も含む）。
        var sql = $"SELECT DISTINCT m.{Quote("GroupId")} FROM {Quote("GroupMembers")} m "
            + $"INNER JOIN {Quote("Groups")} g ON g.{Quote("GroupId")} = m.{Quote("GroupId")} "
            + $"WHERE g.{Quote("TenantId")} = @tenant AND g.{Quote("Disabled")} = @disabled "
            + (dept > 0 ? $"AND (m.{Quote("UserId")} = @user OR m.{Quote("DeptId")} = @dept)" : $"AND m.{Quote("UserId")} = @user");
        await using var groups = Command(connection, sql, ("@tenant", options.TenantId), ("@disabled", false), ("@user", userId));
        if (dept > 0)
        {
            Add(groups, "@dept", dept);
        }

        await using var reader = await groups.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (members.Contains("Group" + Convert.ToInt32(reader.GetValue(0), CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture)))
            {
                return true;
            }
        }

        return false;
    }

    // PasskeyConnectionString があればそれで、なければ UserConnectionString で読む。テナントの行がなければ、本体と同じく制限なし。
    private async Task<string?> ReadContractSettingsAsync(CancellationToken cancellationToken)
    {
        await using var connection = factory.CreatePasskeyReader();
        await connection.OpenAsync(cancellationToken);
        await using var command = Command(connection,
            $"SELECT {Quote("ContractSettings")} FROM {Quote("Tenants")} WHERE {Quote("TenantId")} = @tenant",
            ("@tenant", options.TenantId));
        return await command.ExecuteScalarAsync(cancellationToken) as string;
    }

    private string Quote(string identifier) => rds.Dbms.ToLowerInvariant() switch
    {
        "sqlserver" => $"[{identifier}]",
        "mysql" => $"`{identifier}`",
        _ => $"\"{identifier}\""
    };

    // 識別子は固定値、値は必ずパラメーター。
    private DbCommand Command(DbConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.CommandTimeout = rds.SqlCommandTimeOut;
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
