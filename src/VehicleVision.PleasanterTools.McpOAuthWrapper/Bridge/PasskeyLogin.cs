using System.Globalization;
using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.Core.Passkey;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// パスキーログインモード（#421）の設定。LoginModes に Passkey を含めたときだけ使う（既定は無効）。
// 登録・削除は Pleasanter の画面で行い、ラッパーは本体の Passkeys を読むだけ。
public sealed class PasskeyLoginOptions
{
    // 本体の Authentication.json の PasskeyParameters:ServerDomain と同じ値（本体がパスキーを登録した RP ID）。
    public string RpId { get; set; } = "";

    // 接続元ごとの、15 分あたりの失敗の上限。
    public int MaxAttemptsPerIp { get; set; } = 20;

    // テナントの許可 IP アドレスを確かめない利用者。本体の Security.json の IpRestrictionExcludeMembers と同じ書き方。
    public List<string> IpRestrictionExcludeMembers { get; set; } = [];

    internal static bool IsExcludeMember(string? member)
    {
        foreach (var kind in (string[])["User", "Dept", "Group"])
        {
            if (member is not null && member.StartsWith(kind, StringComparison.Ordinal))
            {
                var id = member[kind.Length..];
                return id.Length > 0 && id[0] != '0' && int.TryParse(id, NumberStyles.None, CultureInfo.InvariantCulture, out _);
            }
        }

        return false;
    }

    // 認可画面のオリジン（ブラウザーが clientDataJSON に入れる形）。要求のヘッダーからは決めず、Issuer から決める。
    internal static string OriginOf(string issuer)
    {
        var uri = new Uri(issuer);
        return $"{uri.Scheme}://{uri.IdnHost}" + (uri.IsDefaultPort ? "" : $":{uri.Port}");
    }

    internal void Validate(string issuer)
    {
        if (!PleasanterPasskeyVerifier.IsValidRpId(RpId))
        {
            throw new InvalidOperationException("PasskeyLogin:RpId は、Pleasanter の ServerDomain と同じホスト名（小文字。IP アドレスは不可）で指定してください。");
        }

        if (!PleasanterPasskeyVerifier.IsValidOrigin(OriginOf(issuer)))
        {
            throw new InvalidOperationException("パスキーログインは、Issuer が HTTPS（開発用は localhost の HTTP）のときだけ使えます。");
        }

        if (MaxAttemptsPerIp is < 1 or > 1000)
        {
            throw new InvalidOperationException("PasskeyLogin:MaxAttemptsPerIp は 1～1000 で設定してください。");
        }

        if (IpRestrictionExcludeMembers.Any(member => !IsExcludeMember(member)))
        {
            throw new InvalidOperationException("PasskeyLogin:IpRestrictionExcludeMembers は User{ID}・Dept{ID}・Group{ID}（ID は 1 以上）で指定してください。");
        }
    }

    // RP ID が認可画面のホストそのもの・親ドメインでなければ、Related Origin Requests のファイルが要る。
    internal bool NeedsRelatedOrigin(string issuer)
    {
        var host = new Uri(issuer).IdnHost;
        return !host.Equals(RpId, StringComparison.OrdinalIgnoreCase) && !host.EndsWith("." + RpId, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>PasskeyLogin の設定の生の値の検査。綴りの違う項目や型の合わない値が黙って既定値になる事故を防ぐ。値はメッセージに含めない。</summary>
public static class PasskeyLoginConfigCheck
{
    internal static readonly IReadOnlyDictionary<string, ConfigKind> Keys = ConfigShape.Keys(
        ("RpId", ConfigKind.Text), ("MaxAttemptsPerIp", ConfigKind.Int), ("IpRestrictionExcludeMembers", ConfigKind.List));

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        ConfigShape.Check(general.GetSection("PasskeyLogin"), Keys, problems);
        ConfigShape.Throw("PasskeyLogin", problems);
    }
}

// Pleasanter の Passkeys を読むだけ（SELECT 1 文）。接続は PasskeyConnectionString（未設定なら通常の読み取り接続）。
public sealed class PleasanterPasskeyReader(IPleasanterConnectionFactory factory, RdsOptions options) : IPleasanterPasskeyStore
{
    public async Task<PleasanterPasskeyRecord?> FindAsync(string credentialId, CancellationToken cancellationToken)
    {
        string Quote(string identifier) => options.Dbms.ToLowerInvariant() switch
        {
            "sqlserver" => $"[{identifier}]",
            "mysql" => $"`{identifier}`",
            _ => $"\"{identifier}\""
        };
        await using var connection = factory.CreatePasskeyReader();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Quote("CredentialId")}, {Quote("UserId")}, {Quote("PasskeyData")} FROM {Quote("Passkeys")} "
            + $"WHERE {Quote("CredentialId")} = @credential";
        command.CommandTimeout = options.SqlCommandTimeOut;
        var credential = command.CreateParameter(); credential.ParameterName = "@credential"; credential.Value = credentialId;
        command.Parameters.Add(credential);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        var record = new PleasanterPasskeyRecord(reader.GetString(0), reader.IsDBNull(1) ? 0 : Convert.ToInt32(reader.GetValue(1)),
            reader.IsDBNull(2) ? "" : reader.GetString(2));
        // 一意でないときは曖昧な認証をしない。
        return await reader.ReadAsync(cancellationToken) ? null : record;
    }
}
