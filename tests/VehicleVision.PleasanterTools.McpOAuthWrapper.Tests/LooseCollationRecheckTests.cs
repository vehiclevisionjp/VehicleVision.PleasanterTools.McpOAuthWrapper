using System.Data.Common;
using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 照合順序が緩い DB（アクセント・末尾の空白・全角半角・大文字小文字を同一視する）を模して、C# 側の再確認を確かめる。
// SQLite の lower() を、そのような畳み込みをする関数へ差し替える。実際の SQL Server・PostgreSQL・MySQL の照合順序では確かめていない。
public sealed class LooseCollationRecheckTests : IDisposable
{
    private readonly string _name = "loose" + Guid.NewGuid().ToString("N");
    private readonly SqliteConnection _keeper;
    private readonly RdsOptions _rds = new() { Dbms = "PostgreSQL", SqlCommandTimeOut = 30 };

    public LooseCollationRecheckTests()
    {
        _keeper = Open();
        using var command = _keeper.CreateCommand();
        command.CommandText = """
            CREATE TABLE Users (TenantId INTEGER, UserId INTEGER PRIMARY KEY, LoginId TEXT, Password TEXT, PasswordExpirationTime TEXT NULL,
                UserSettings TEXT NULL, ScimExternalId TEXT NULL);
            """;
        command.ExecuteNonQuery();
    }

    public void Dispose() => _keeper.Dispose();

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection($"Data Source={_name};Mode=Memory;Cache=Shared");
        connection.Open();
        connection.CreateFunction<string?, string?>("lower", Fold, isDeterministic: true);
        return connection;
    }

    private static string? Fold(string? value)
    {
        if (value is null)
        {
            return null;
        }

        var decomposed = value.Normalize(NormalizationForm.FormKD);
        var builder = new StringBuilder();
        foreach (var c in decomposed)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark)
            {
                builder.Append(char.ToLowerInvariant(c));
            }
        }

        return builder.ToString().TrimEnd(' ');
    }

    private void Insert(int userId, string loginId, string? scim = null)
    {
        using var command = _keeper.CreateCommand();
        command.CommandText = "INSERT INTO Users (TenantId, UserId, LoginId, Password, ScimExternalId) VALUES (1, @id, @login, 'x', @scim)";
        command.Parameters.AddWithValue("@id", userId);
        command.Parameters.AddWithValue("@login", loginId);
        command.Parameters.AddWithValue("@scim", (object?)scim ?? DBNull.Value);
        command.ExecuteNonQuery();
    }

    private sealed class Factory(Func<SqliteConnection> open) : IPleasanterConnectionFactory
    {
        public DbConnection Create() => open();
    }

    private PleasanterIdentityStore IdentityStore() => new(new Factory(Open), _rds);

    private PleasanterCredentialStore CredentialStore() => new(new Factory(Open), _rds);

    [Theory]
    [InlineData("josé", "jose")]
    [InlineData("jose ", "jose")]
    [InlineData("ｊｏｓｅ", "jose")]
    [InlineData("jose", "josé")]
    [InlineData("jose", "jose ")]
    public async Task 緩い照合順序でDBが返した別綴りの行は大文字小文字の指定によらず見つからない(string stored, string claim)
    {
        Insert(1, stored);
        foreach (var caseInsensitive in new[] { true, false })
        {
            Assert.Null(await IdentityStore().FindAsync(1, IdpMatchOptions.LoginIdColumn, claim, caseInsensitive, CancellationToken.None));
        }
    }

    [Fact]
    public async Task 大文字小文字の再確認は指定に従う()
    {
        Insert(1, "Jose");
        var store = IdentityStore();
        Assert.NotNull(await store.FindAsync(1, IdpMatchOptions.LoginIdColumn, "jose", true, CancellationToken.None));
        Assert.Null(await store.FindAsync(1, IdpMatchOptions.LoginIdColumn, "jose", false, CancellationToken.None));
        Assert.NotNull(await store.FindAsync(1, IdpMatchOptions.LoginIdColumn, "Jose", false, CancellationToken.None));
    }

    [Fact]
    public async Task 接頭辞を付けた値で再確認する()
    {
        Insert(1, "alpha:Jose");
        Insert(2, "alpha:josé");
        var store = IdentityStore();
        var found = await store.FindAsync(1, IdpMatchOptions.LoginIdColumn, "alpha:jose", true, CancellationToken.None);
        Assert.Equal(1, found?.UserId);
        Assert.Null(await store.FindAsync(1, IdpMatchOptions.LoginIdColumn, "jose", true, CancellationToken.None));
    }

    [Fact]
    public async Task DBが同一視した複数行のうち厳密に一致する1行だけが残れば通し厳密に一致する行が複数なら拒否する()
    {
        Insert(1, "jose");
        Insert(2, "josé");
        var store = IdentityStore();
        var found = await store.FindAsync(1, IdpMatchOptions.LoginIdColumn, "jose", true, CancellationToken.None);
        Assert.Equal(1, found?.UserId);
        Insert(3, "JOSE");
        Assert.Null(await store.FindAsync(1, IdpMatchOptions.LoginIdColumn, "jose", true, CancellationToken.None));
        var exact = await store.FindAsync(1, IdpMatchOptions.LoginIdColumn, "jose", false, CancellationToken.None);
        Assert.Equal(1, exact?.UserId);
    }

    [Fact]
    public async Task 外部ID列でも再確認する()
    {
        Insert(1, "a", "ext-é");
        Assert.Null(await IdentityStore().FindAsync(1, IdpMatchOptions.ScimExternalIdColumn, "ext-e", true, CancellationToken.None));
        Assert.NotNull(await IdentityStore().FindAsync(1, IdpMatchOptions.ScimExternalIdColumn, "EXT-É", true, CancellationToken.None));
    }

    [Theory]
    [InlineData("josé", "jose")]
    [InlineData("jose ", "jose")]
    [InlineData("ｊｏｓｅ", "jose")]
    public async Task IDパスワードモードのログインIDも緩い照合順序で別綴りの行を拒否する(string stored, string input)
    {
        Insert(1, stored);
        Assert.Null(await CredentialStore().FindByLoginIdAsync(1, input, readPassword: false, CancellationToken.None));
        Assert.Null(await CredentialStore().FindByLoginIdAsync(1, input, readPassword: true, CancellationToken.None));
    }

    [Fact]
    public async Task IDパスワードモードは別綴りの行が混ざっても厳密に一致する1行だけなら通す()
    {
        Insert(1, "Jose");
        Insert(2, "josé");
        var store = CredentialStore();
        Assert.Equal(1, (await store.FindByLoginIdAsync(1, "jose", readPassword: false, CancellationToken.None))?.UserId);
        Insert(3, "JOSE");
        Assert.Null(await store.FindByLoginIdAsync(1, "jose", readPassword: false, CancellationToken.None));
    }
}
