using System.Text.Json.Serialization;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using MySqlConnector;
using Npgsql;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// ログイン中の API キーの自動発行（規約 7 の特例 2(c)、#388）の設定。既定は無効。
/// 書き込み用の接続文字列と HMAC の秘密は、環境変数（MCP_GENERAL_AutoIssueApiKey__ConnectionString、
/// MCP_GENERAL_AutoIssueApiKey__HmacSecretHex）だけで渡す。General.json に書くと起動しない。
/// DBMS は Rds.json の Dbms を使う（読み取りと同じ DB）。Dbms を書くときは Rds.json と同じ値にする（McpServer の設定名に合わせる）。
/// </summary>
public sealed class AutoIssueApiKeyOptions
{
    public const string ConnectionStringVariable = "MCP_GENERAL_AutoIssueApiKey__ConnectionString";
    public const string HmacSecretVariable = "MCP_GENERAL_AutoIssueApiKey__HmacSecretHex";

    public bool Enabled { get; set; }

    // 環境変数だけ。Users の ApiKey・UpdatedTime の UPDATE と、条件に使う列の SELECT だけを許した、読み取りとは別の資格情報。
    [JsonIgnore]
    public string ConnectionString { get; set; } = "";

    // 証左（追記のみ、1 行 1 件の JSON）のファイル。複数台では台ごとに別のファイルにする。
    public string EvidenceLogPath { get; set; } = "";

    // 環境変数だけ。証左に残すキーの HMAC-SHA256 の秘密（16 進、32 文字以上）。
    [JsonIgnore]
    public string HmacSecretHex { get; set; } = "";

    // 任意。省略すると Rds.json の Dbms。書くなら Rds.json と同じ値（PostgreSQL、SQLServer、MySQL）。
    public string Dbms { get; set; } = "";

    // 任意。Users・Tenants を既定のスキーマ以外に置くときのスキーマ名（英数字・_・.・- だけ）。
    public string SchemaName { get; set; } = "";

    public int CommandTimeoutSeconds { get; set; } = 15;
}

/// <summary>
/// AutoIssueApiKey の生の値の検査（綴りの違い・型の誤りを起動時に拒否する）と、秘密を General.json に書いていないかの検査。
/// 値そのものはメッセージに含めない。
/// </summary>
public static class AutoIssueApiKeyConfigCheck
{
    private const string Section = "AutoIssueApiKey";

    internal static readonly IReadOnlyDictionary<string, ConfigKind> Keys = ConfigShape.Keys(
        ("Enabled", ConfigKind.Bool), ("ConnectionString", ConfigKind.Text), ("EvidenceLogPath", ConfigKind.Text),
        ("HmacSecretHex", ConfigKind.Text), ("Dbms", ConfigKind.Text), ("SchemaName", ConfigKind.Text),
        ("CommandTimeoutSeconds", ConfigKind.Int));

    /// <param name="general">General.json と環境変数を合わせた設定。</param>
    /// <param name="fileOnly">General.json だけの設定（秘密がファイルにないことを確かめる）。</param>
    public static void Validate(IConfiguration general, IConfiguration fileOnly)
    {
        var problems = new List<string>();
        ConfigShape.Check(general.GetSection(Section), Keys, problems);
        foreach (var name in new[] { "ConnectionString", "HmacSecretHex" })
        {
            if (!string.IsNullOrEmpty(fileOnly.GetSection(Section)[name]))
            {
                problems.Add($"{Section}:{name} は General.json に書かず、環境変数 MCP_GENERAL_{Section}__{name} で指定してください。");
            }
        }

        ConfigShape.Throw(Section, problems);
    }
}

/// <summary>起動時の検査（Rds.json と合わせて確かめる）。メッセージに接続文字列・秘密の値を含めない。</summary>
public static class AutoIssueApiKeySetup
{
    public static void Validate(BridgeOptions options, RdsOptions rds)
    {
        var auto = options.AutoIssueApiKey;
        if (!auto.Enabled)
        {
            return;
        }

        if (!DbmsNames.TryParse(rds.Dbms, out var dbms))
        {
            throw new InvalidOperationException("AutoIssueApiKey には、Rds.json の Dbms（PostgreSQL、SQLServer、MySQL）が必要です。");
        }

        if (!string.IsNullOrWhiteSpace(auto.Dbms) && (!DbmsNames.TryParse(auto.Dbms, out var own) || own != dbms))
        {
            throw new InvalidOperationException("AutoIssueApiKey:Dbms は、Rds.json の Dbms と同じ値にしてください（省略すると Rds.json の値を使います）。");
        }

        if (!string.IsNullOrWhiteSpace(auto.SchemaName) && !DbmsNames.IsValidSchemaName(auto.SchemaName))
        {
            throw new InvalidOperationException("AutoIssueApiKey:SchemaName には、英数字・_・.・- だけの 128 文字以内の名前を指定してください。");
        }

        if (string.IsNullOrWhiteSpace(auto.ConnectionString))
        {
            throw new InvalidOperationException(
                $"AutoIssueApiKey:Enabled には、書き込み用の接続文字列を環境変数 {AutoIssueApiKeyOptions.ConnectionStringVariable} で指定してください。");
        }

        if (KeyFingerprint.ParseSecret(auto.HmacSecretHex) is null)
        {
            throw new InvalidOperationException(
                $"AutoIssueApiKey:Enabled には、環境変数 {AutoIssueApiKeyOptions.HmacSecretVariable} に 16 進 {KeyFingerprint.MinimumSecretBytes * 2} 文字以上の秘密を指定してください。");
        }

        if (string.IsNullOrWhiteSpace(auto.EvidenceLogPath))
        {
            throw new InvalidOperationException("AutoIssueApiKey:Enabled には、証左のファイル（EvidenceLogPath）が必要です。");
        }

        if (auto.CommandTimeoutSeconds is < 1 or > 300)
        {
            throw new InvalidOperationException("AutoIssueApiKey:CommandTimeoutSeconds は 1～300 で設定してください。");
        }

        if (!options.UsesPasswordLogin && !options.UsesOidcLogin && !options.UsesSamlLogin && !options.UsesWindowsLogin)
        {
            throw new InvalidOperationException(
                "AutoIssueApiKey:Enabled は、LoginModes に Windows・Password・Oidc・Saml のいずれかを含めたときだけ指定できます。");
        }

        var write = LoginName(dbms, auto.ConnectionString)
            ?? throw new InvalidOperationException("AutoIssueApiKey の書き込み用の接続文字列を解釈できません。");
        if (write.Length == 0)
        {
            throw new InvalidOperationException("AutoIssueApiKey の書き込み用の接続文字列には、DB ユーザーを明示してください。");
        }

        foreach (var read in new[] { rds.UserConnectionString, rds.PasswordConnectionString, rds.TotpConnectionString, rds.PasskeyConnectionString })
        {
            if (string.IsNullOrWhiteSpace(read))
            {
                continue;
            }

            var login = LoginName(dbms, read)
                ?? throw new InvalidOperationException("Rds.json の読み取り用の接続文字列を解釈できないため、書き込み用の資格情報と別かを確かめられません。");
            if (string.Equals(login, write, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "AutoIssueApiKey の書き込み用の資格情報は、Rds.json の読み取り用（UserConnectionString など）と別の DB ユーザーにしてください。");
            }
        }
    }

    // 接続文字列のログイン名。SQL Server の統合認証は、同じプロセスの資格情報になるため、同じ名前として扱う。解釈できなければ null。
    internal static string? LoginName(Dbms dbms, string connectionString)
    {
        try
        {
            return dbms switch
            {
                Dbms.SqlServer => SqlServerLogin(connectionString),
                Dbms.PostgreSql => (new NpgsqlConnectionStringBuilder(connectionString).Username ?? "").Trim(),
                _ => new MySqlConnectionStringBuilder(connectionString).UserID.Trim()
            };
        }
        catch (Exception e) when (e is ArgumentException or FormatException or KeyNotFoundException or InvalidOperationException)
        {
            return null;
        }
    }

    // 接続は作らず、キーワードだけを読む（SqlConnectionStringBuilder を使うと、接続の設定として扱われるため使わない）。
    private static string SqlServerLogin(string connectionString)
    {
        var builder = new System.Data.Common.DbConnectionStringBuilder { ConnectionString = connectionString };
        string Read(params string[] keys)
        {
            foreach (var key in keys)
            {
                if (builder.TryGetValue(key, out var value) && value is not null)
                {
                    return Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)?.Trim() ?? "";
                }
            }

            return "";
        }

        var integrated = Read("Integrated Security", "Trusted_Connection");
        return integrated.Equals("true", StringComparison.OrdinalIgnoreCase) || integrated.Equals("sspi", StringComparison.OrdinalIgnoreCase)
            || integrated.Equals("yes", StringComparison.OrdinalIgnoreCase)
            ? "(integrated)"
            : Read("User ID", "UID", "User");
    }
}
