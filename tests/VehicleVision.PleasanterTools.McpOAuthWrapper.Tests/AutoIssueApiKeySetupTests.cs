using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ログイン中の API キーの自動発行（規約 7 の特例 2(c)、#388）の起動時の検査。値（接続文字列・秘密）はメッセージに出さない。
public class AutoIssueApiKeySetupTests
{
    private const string Secret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    private const string Writer = "Host=db.test;Username=wrapper_writer;Password=writer-password-value";

    private static (BridgeOptions Options, RdsOptions Rds) Good(string dbms = "PostgreSQL")
    {
        var options = new BridgeOptions { LoginModes = ["Password"] };
        options.AutoIssueApiKey.Enabled = true;
        options.AutoIssueApiKey.ConnectionString = Writer;
        options.AutoIssueApiKey.HmacSecretHex = Secret;
        options.AutoIssueApiKey.EvidenceLogPath = "App_Data/Wrapper/apikey-auto-issue.jsonl";
        var rds = new RdsOptions { Dbms = dbms, UserConnectionString = "Host=db.test;Username=wrapper_reader;Password=reader-password-value" };
        return (options, rds);
    }

    private static string Rejected(BridgeOptions options, RdsOptions rds)
    {
        var message = Assert.Throws<InvalidOperationException>(() => AutoIssueApiKeySetup.Validate(options, rds)).Message;
        Assert.DoesNotContain("password-value", message);
        Assert.DoesNotContain(Secret, message);
        return message;
    }

    [Fact]
    public void 正しい設定と無効のときは通る()
    {
        var (options, rds) = Good();
        AutoIssueApiKeySetup.Validate(options, rds);
        var disabled = new BridgeOptions { LoginModes = ["ApiKey"] };
        AutoIssueApiKeySetup.Validate(disabled, new RdsOptions { UserConnectionString = "not parsed" });
    }

    [Theory]
    [InlineData("UserConnectionString")]
    [InlineData("PasswordConnectionString")]
    [InlineData("TotpConnectionString")]
    public void 書き込み用と読み取り用が同じDBユーザーなら起動しない(string property)
    {
        var (options, rds) = Good();
        typeof(RdsOptions).GetProperty(property)!.SetValue(rds, "Host=db.test;Username=WRAPPER_WRITER;Password=reader-password-value");
        Assert.Contains("別の DB ユーザー", Rejected(options, rds));
    }

    [Fact]
    public void SQLServerの統合認証どうしは同じ資格情報として起動しない()
    {
        var (options, rds) = Good("SQLServer");
        options.AutoIssueApiKey.ConnectionString = "Server=db.test;Database=Implem.Pleasanter;Integrated Security=true";
        rds.UserConnectionString = "Server=db.test;Database=Implem.Pleasanter;Integrated Security=true";
        Assert.Contains("別の DB ユーザー", Rejected(options, rds));
        rds.UserConnectionString = "Server=db.test;Database=Implem.Pleasanter;User ID=wrapper_reader;Password=reader-password-value";
        AutoIssueApiKeySetup.Validate(options, rds);
    }

    [Fact]
    public void DbmsとSchemaNameとタイムアウトを検査する()
    {
        var (options, rds) = Good();
        options.AutoIssueApiKey.Dbms = "postgresql";
        options.AutoIssueApiKey.SchemaName = "Implem.Pleasanter";
        options.AutoIssueApiKey.CommandTimeoutSeconds = 300;
        AutoIssueApiKeySetup.Validate(options, rds);

        options.AutoIssueApiKey.Dbms = "MySQL";
        Assert.Contains("AutoIssueApiKey:Dbms", Rejected(options, rds));

        (options, rds) = Good();
        options.AutoIssueApiKey.SchemaName = "x\"; DROP TABLE Users; --";
        Assert.Contains("AutoIssueApiKey:SchemaName", Rejected(options, rds));

        (options, rds) = Good();
        options.AutoIssueApiKey.CommandTimeoutSeconds = 301;
        Assert.Contains("CommandTimeoutSeconds", Rejected(options, rds));
    }

    [Fact]
    public void 必要な値が欠けるか条件に合わなければ起動しない()
    {
        var (options, rds) = Good();
        options.AutoIssueApiKey.ConnectionString = "";
        Assert.Contains(AutoIssueApiKeyOptions.ConnectionStringVariable, Rejected(options, rds));

        (options, rds) = Good();
        options.AutoIssueApiKey.HmacSecretHex = "0011";
        Assert.Contains(AutoIssueApiKeyOptions.HmacSecretVariable, Rejected(options, rds));

        (options, rds) = Good();
        options.AutoIssueApiKey.HmacSecretHex = new string('z', 64);
        Assert.Contains(AutoIssueApiKeyOptions.HmacSecretVariable, Rejected(options, rds));

        (options, rds) = Good();
        options.AutoIssueApiKey.EvidenceLogPath = " ";
        Assert.Contains("EvidenceLogPath", Rejected(options, rds));

        (options, rds) = Good();
        options.AutoIssueApiKey.CommandTimeoutSeconds = 0;
        Assert.Contains("CommandTimeoutSeconds", Rejected(options, rds));

        // API キーの入力・PleasanterSession だけでは対象の経路がない（PleasanterSession は特例 2(b) のまま）。
        (options, rds) = Good();
        options.LoginModes = ["ApiKey", "PleasanterSession"];
        Assert.Contains("LoginModes", Rejected(options, rds));

        (options, rds) = Good();
        options.AutoIssueApiKey.ConnectionString = "Host=db.test;Password=writer-password-value";
        Assert.Contains("DB ユーザーを明示", Rejected(options, rds));
    }

    [Fact]
    public void 秘密をGeneralJsonに書くと起動せず環境変数だけなら通る()
    {
        static IConfiguration Config(params (string Key, string Value)[] items)
            => new ConfigurationBuilder().AddInMemoryCollection(items.ToDictionary(i => i.Key, i => (string?)i.Value)).Build();
        var fromEnvironment = Config(("AutoIssueApiKey:Enabled", "true"), ("AutoIssueApiKey:ConnectionString", Writer),
            ("AutoIssueApiKey:HmacSecretHex", Secret));
        AutoIssueApiKeyConfigCheck.Validate(fromEnvironment, Config(("AutoIssueApiKey:Enabled", "true")));

        foreach (var name in new[] { "ConnectionString", "HmacSecretHex" })
        {
            var value = name == "ConnectionString" ? Writer : Secret;
            var file = Config(("AutoIssueApiKey:Enabled", "true"), ($"AutoIssueApiKey:{name}", value));
            var message = Assert.Throws<InvalidOperationException>(() => AutoIssueApiKeyConfigCheck.Validate(file, file)).Message;
            Assert.Contains($"MCP_GENERAL_AutoIssueApiKey__{name}", message);
            Assert.DoesNotContain(value, message);
        }

        var typo = Config(("AutoIssueApiKey:Enabeld", "true"));
        Assert.Throws<InvalidOperationException>(() => AutoIssueApiKeyConfigCheck.Validate(typo, typo));
    }
}
