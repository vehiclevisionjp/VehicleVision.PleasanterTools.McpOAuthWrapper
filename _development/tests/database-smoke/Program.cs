using System.Data.Common;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

var dbms = args[0];
var password = Environment.GetEnvironmentVariable("SMOKE_ADMIN_PASSWORD") ?? throw new InvalidOperationException();
var readerPassword = Environment.GetEnvironmentVariable("SMOKE_READER_PASSWORD") ?? throw new InvalidOperationException();
// ログイン中の API キーの自動発行（#388）の書き込み用。読み取り用と別の DB ユーザーにする。
var issuerPassword = Environment.GetEnvironmentVariable("SMOKE_ISSUER_PASSWORD") ?? throw new InvalidOperationException();
if (!System.Text.RegularExpressions.Regex.IsMatch(readerPassword, "^[A-Za-z0-9!]+$") || !System.Text.RegularExpressions.Regex.IsMatch(issuerPassword, "^[A-Za-z0-9!]+$"))
{
    throw new InvalidOperationException();
}

var port = int.Parse(Environment.GetEnvironmentVariable("SMOKE_PORT")!);
string Connection(string user, string pass, string database) => dbms switch
{
    "SQLServer" => $"Server=127.0.0.1,{port};Database={database};User ID={user};Password={pass};Encrypt=True;TrustServerCertificate=True;Connect Timeout=3",
    "PostgreSQL" => $"Host=127.0.0.1;Port={port};Database={database};Username={user};Password={pass};Timeout=3;Search Path='\"Implem.Pleasanter\"'",
    "MySQL" => $"Server=127.0.0.1;Port={port};Database={database};User ID={user};Password={pass};Connection Timeout=3",
    _ => throw new InvalidOperationException()
};
var adminUser = dbms switch { "SQLServer" => "sa", "PostgreSQL" => "postgres", _ => "root" };
var adminOptions = new RdsOptions { Dbms = dbms, UserConnectionString = Connection(adminUser, password, dbms == "SQLServer" ? "master" : "smoke") };
await using var admin = new PleasanterConnectionFactory(adminOptions).Create();
bool ready = false;
int waitSeconds = int.TryParse(Environment.GetEnvironmentVariable("SMOKE_WAIT_SECONDS"), out var configuredWait) && configuredWait > 0 ? configuredWait : 60;
var waitWatch = System.Diagnostics.Stopwatch.StartNew();
string lastFailure = "";
for (int i = 0; waitWatch.Elapsed.TotalSeconds < waitSeconds; i++)
{
    try { await admin.OpenAsync(); ready = true; break; }
    catch (DbException e)
    {
        // メッセージには接続先が含まれうるため、型と番号だけを残す。
        lastFailure = e switch
        {
            Microsoft.Data.SqlClient.SqlException s => $"{e.GetType().Name} Number={s.Number}",
            MySqlConnector.MySqlException m => $"{e.GetType().Name} Number={m.Number}",
            Npgsql.PostgresException p => $"{e.GetType().Name} SqlState={p.SqlState}",
            _ => e.GetType().Name
        };
        await Task.Delay(1000);
    }
}
if (!ready)
{
    // 例外で落とすとコアダンプになるため、診断を出して専用の終了コード 3 で終える（workflow が状態の出力と再試行に使う）。
    Console.Error.WriteLine($"データベース起動待ちがタイムアウトしました。待機 {waitWatch.Elapsed.TotalSeconds:F0} 秒（上限 {waitSeconds} 秒）、最後の失敗: {lastFailure}");
    Environment.Exit(3);
}
Console.WriteLine($"{dbms} 起動待ち: {waitWatch.Elapsed.TotalSeconds:F1} 秒");

async Task Execute(string sql)
{
    await using var command = admin.CreateCommand(); command.CommandText = sql; await command.ExecuteNonQueryAsync();
}
string Quote(string name) => dbms switch { "SQLServer" => "[" + name + "]", "MySQL" => "`" + name + "`", _ => "\"" + name + "\"" };
string[] names = ["TenantId", "UserId", "LoginId", "ApiKey", "Disabled", "Lockout", "LoginExpirationLimit", "LoginExpirationPeriod", "LastLoginTime"];
if (dbms == "SQLServer")
{
    await Execute("CREATE DATABASE smoke");
    await Execute($"CREATE LOGIN mcp_reader WITH PASSWORD='{readerPassword}'");
    await admin.ChangeDatabaseAsync("smoke");
    await Execute("CREATE USER mcp_reader FOR LOGIN mcp_reader");
}
if (dbms == "PostgreSQL")
{
    await Execute("CREATE SCHEMA \"Implem.Pleasanter\"");
}

string flag = dbms == "PostgreSQL" ? "boolean" : dbms == "SQLServer" ? "bit" : "tinyint(1)";
string date = dbms == "PostgreSQL" ? "timestamp" : dbms == "SQLServer" ? "datetime2" : "datetime";
string text = dbms == "SQLServer" ? "nvarchar(max)" : "text";
await Execute($"CREATE TABLE {Quote("Users")} ({Quote(names[0])} int NOT NULL, {Quote(names[1])} int NOT NULL, {Quote(names[2])} varchar(256) NOT NULL, {Quote(names[3])} varchar(256) NULL, {Quote(names[4])} {flag} NOT NULL, {Quote(names[5])} {flag} NOT NULL, {Quote(names[6])} {date} NULL, {Quote(names[7])} int NOT NULL, {Quote(names[8])} {date} NULL, {Quote("UserSettings")} {text} NULL)");
var key = Guid.NewGuid().ToString("N");
await using (var insert = admin.CreateCommand())
{
    insert.CommandText = $"INSERT INTO {Quote("Users")} ({string.Join(",",names.Select(Quote))}) VALUES ({string.Join(",",Enumerable.Range(0,9).Select(i=>"@p"+i))})";
    object[] values = [1, 42, "select-smoke", key, false, false, DBNull.Value, 30, new DateTime(2026,10,6,0,0,0,DateTimeKind.Unspecified)];
    for (int i=0;i<values.Length;i++) { var p=insert.CreateParameter();p.ParameterName="@p"+i;p.Value=values[i];insert.Parameters.Add(p); }
    await insert.ExecuteNonQueryAsync();
}
string columns = string.Join(",",names.Select(Quote));
if (dbms == "SQLServer")
{
    await Execute($"GRANT SELECT ({columns}) ON dbo.Users TO mcp_reader");
}

if (dbms == "PostgreSQL")
{
    await Execute($"CREATE ROLE mcp_reader LOGIN PASSWORD '{readerPassword}'");
    await Execute("GRANT USAGE ON SCHEMA \"Implem.Pleasanter\" TO mcp_reader");
    await Execute($"GRANT SELECT ({columns}) ON \"Implem.Pleasanter\".\"Users\" TO mcp_reader");
}
if (dbms == "MySQL")
{
    await Execute($"CREATE USER 'mcp_reader'@'%' IDENTIFIED BY '{readerPassword}'");
    await Execute($"GRANT SELECT ({columns}) ON smoke.Users TO 'mcp_reader'@'%'");
}
var options = new RdsOptions { Dbms = dbms, UserConnectionString = Connection("mcp_reader", readerPassword, "smoke"), SqlCommandTimeOut = 10 };
var factory = new PleasanterConnectionFactory(options);
var store = new PleasanterUserStore(factory, options);
var byId = await store.FindByIdAsync(1,42,CancellationToken.None);
var byKey = await store.FindByApiKeyAsync(1,key,CancellationToken.None);
if (byId is null || byKey != byId || byId.LoginId != "select-smoke" || !byId.VerifyApiKey(key) || byId.Disabled || byId.Lockout || byId.LoginExpirationLimit != null || byId.LoginExpirationPeriod != 30 || byId.LastLoginTime != new DateTime(2026,10,6))
{
    throw new InvalidOperationException("SELECT の列変換結果が一致しません。");
}

if (await store.FindByIdAsync(2,42,CancellationToken.None) != null || await store.FindByApiKeyAsync(1,"' OR 1=1 --",CancellationToken.None) != null)
{
    throw new InvalidOperationException("検索条件が一致しません。");
}

await using var reader = factory.Create(); await reader.OpenAsync();
await using var write = reader.CreateCommand();write.CommandText=$"DELETE FROM {Quote("Users")} WHERE {Quote("UserId")}=42";
bool denied=false;
try { await write.ExecuteNonQueryAsync(); }
catch (DbException e) when (dbms == "PostgreSQL" && e.SqlState == "42501" || dbms == "SQLServer" && e is Microsoft.Data.SqlClient.SqlException { Number:229 } || dbms == "MySQL" && e is MySqlConnector.MySqlException { Number:1142 }) { denied=true; }
if(!denied)
{
    throw new InvalidOperationException("読み取り専用権限ではありません。");
}

await using var version = admin.CreateCommand();version.CommandText=dbms switch { "SQLServer"=>"SELECT CAST(SERVERPROPERTY('ProductVersion') AS varchar(32))", "PostgreSQL"=>"SHOW server_version",_=>"SELECT VERSION()" };
await AutoIssueSmoke();
Console.WriteLine($"{dbms} {await version.ExecuteScalarAsync()}: 接続・9列SELECT・ID/キー検索・テナント分離・書き込み拒否・自動発行 OK");

// ログイン中の API キーの自動発行（#388）。McpServer と同じ判定・手順・証左を実 DB で確かめる。
// 書き込み用の DB ユーザーの最小権限（ApiKey と UpdatedTime の UPDATE）、条件付き UPDATE、本体と同じ API 可否の読み取り、証左の連鎖。
async Task AutoIssueSmoke()
{
    await Execute($"ALTER TABLE {Quote("Users")} ADD {Quote("AllowApi")} {flag} NULL");
    await Execute($"ALTER TABLE {Quote("Users")} ADD {Quote("TimeZone")} varchar(64) NULL");
    await Execute($"ALTER TABLE {Quote("Users")} ADD {Quote("UpdatedTime")} {date} NULL");
    await Execute($"CREATE TABLE {Quote("Tenants")} ({Quote("TenantId")} int NOT NULL, {Quote("DisableApi")} {flag} NULL, "
        + $"{Quote("ContractSettings")} {text} NULL, {Quote("ContractDeadline")} {date} NULL)");
    // 1: 既定。3: テナントの API 禁止。4: 契約の期限切れ。5: 契約で API なし。2: テナントの行なし。
    (int Tenant, bool DisableApi, object Settings, object Deadline)[] tenantRows =
    [
        (1, false, DBNull.Value, DBNull.Value), (3, true, DBNull.Value, DBNull.Value),
        (4, false, DBNull.Value, new DateTime(2020, 1, 1)), (5, false, "{\"Api\":false}", new DateTime(2099, 1, 1))
    ];
    foreach (var row in tenantRows)
    {
        await using var tenants = admin.CreateCommand();
        tenants.CommandText = $"INSERT INTO {Quote("Tenants")} ({Quote("TenantId")},{Quote("DisableApi")},{Quote("ContractSettings")},{Quote("ContractDeadline")}) VALUES (@t,@d,@s,@c)";
        object[] values = [row.Tenant, row.DisableApi, row.Settings, row.Deadline];
        string[] parameterNames = ["@t", "@d", "@s", "@c"];
        for (int i = 0; i < values.Length; i++)
        {
            var p = tenants.CreateParameter(); p.ParameterName = parameterNames[i]; p.Value = values[i]; tenants.Parameters.Add(p);
        }

        await tenants.ExecuteNonQueryAsync();
    }

    // 43: キーなし（発行する）。44: 利用者の API 禁止。45: 空文字のキー（同時の発行）。46: 拒否リスト。47: 無効。48: 既存のキー。
    // 50: テナントの行なし。51: テナントの API 禁止。52: テナントの API 禁止を AllowApi で上書き。53: 契約の期限切れ。54: 契約で API なし。
    var oldTime = new DateTime(2020, 1, 1);
    (int Tenant, int User, object Key, bool Disabled, object Settings, bool AllowApi)[] rows =
    [
        (1, 43, DBNull.Value, false, DBNull.Value, false), (1, 44, DBNull.Value, false, "{\"DisableApi\":true}", true), (1, 45, "", false, DBNull.Value, false),
        (1, 46, DBNull.Value, false, DBNull.Value, false), (1, 47, DBNull.Value, true, DBNull.Value, false), (1, 48, "smoke-existing-key", false, DBNull.Value, false),
        (2, 50, DBNull.Value, false, DBNull.Value, false), (3, 51, DBNull.Value, false, DBNull.Value, false), (3, 52, DBNull.Value, false, DBNull.Value, true),
        (4, 53, DBNull.Value, false, DBNull.Value, true), (5, 54, DBNull.Value, false, DBNull.Value, true)
    ];
    string[] autoNames = [.. names, "UserSettings", "AllowApi", "UpdatedTime"];
    foreach (var row in rows)
    {
        await using var insert = admin.CreateCommand();
        insert.CommandText = $"INSERT INTO {Quote("Users")} ({string.Join(",", autoNames.Select(Quote))}) VALUES ({string.Join(",", Enumerable.Range(0, autoNames.Length).Select(i => "@p" + i))})";
        object[] values = [row.Tenant, row.User, $"auto-{row.User}", row.Key, row.Disabled, false, DBNull.Value, 30, DBNull.Value, row.Settings, row.AllowApi, oldTime];
        for (int i = 0; i < values.Length; i++)
        {
            var p = insert.CreateParameter(); p.ParameterName = "@p" + i; p.Value = values[i]; insert.Parameters.Add(p);
        }

        await insert.ExecuteNonQueryAsync();
    }

    // 読み取り用には判定に使う Users の 3 列と Tenants の 4 列だけを足す。書き込み用は Users の 3 列の SELECT と ApiKey・UpdatedTime の UPDATE だけ。
    if (dbms == "SQLServer")
    {
        await Execute("GRANT SELECT ([UserSettings],[AllowApi],[TimeZone]) ON dbo.Users TO mcp_reader");
        await Execute("GRANT SELECT ([TenantId],[DisableApi],[ContractSettings],[ContractDeadline]) ON dbo.Tenants TO mcp_reader");
        await Execute($"CREATE LOGIN mcp_issuer WITH PASSWORD='{issuerPassword}'");
        await Execute("CREATE USER mcp_issuer FOR LOGIN mcp_issuer");
        await Execute("GRANT SELECT ([TenantId],[UserId],[ApiKey]) ON dbo.Users TO mcp_issuer");
        await Execute("GRANT UPDATE ([ApiKey],[UpdatedTime]) ON dbo.Users TO mcp_issuer");
    }

    if (dbms == "PostgreSQL")
    {
        await Execute("GRANT SELECT (\"UserSettings\", \"AllowApi\", \"TimeZone\") ON \"Implem.Pleasanter\".\"Users\" TO mcp_reader");
        await Execute("GRANT SELECT (\"TenantId\", \"DisableApi\", \"ContractSettings\", \"ContractDeadline\") ON \"Implem.Pleasanter\".\"Tenants\" TO mcp_reader");
        await Execute($"CREATE ROLE mcp_issuer LOGIN PASSWORD '{issuerPassword}'");
        await Execute("GRANT USAGE ON SCHEMA \"Implem.Pleasanter\" TO mcp_issuer");
        await Execute("GRANT SELECT (\"TenantId\", \"UserId\", \"ApiKey\"), UPDATE (\"ApiKey\", \"UpdatedTime\") ON \"Implem.Pleasanter\".\"Users\" TO mcp_issuer");
    }

    if (dbms == "MySQL")
    {
        await Execute("GRANT SELECT (UserSettings, AllowApi, TimeZone) ON smoke.Users TO 'mcp_reader'@'%'");
        await Execute("GRANT SELECT (TenantId, DisableApi, ContractSettings, ContractDeadline) ON smoke.Tenants TO 'mcp_reader'@'%'");
        await Execute($"CREATE USER 'mcp_issuer'@'%' IDENTIFIED BY '{issuerPassword}'");
        await Execute("GRANT SELECT (TenantId, UserId, ApiKey), UPDATE (ApiKey, UpdatedTime) ON smoke.Users TO 'mcp_issuer'@'%'");
    }

    var issuerConnection = Connection("mcp_issuer", issuerPassword, "smoke");
    var evidencePath = Path.Combine(Path.GetTempPath(), $"autoissue-smoke-{Guid.NewGuid():N}.jsonl");
    var secretHex = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    var bridge = new BridgeOptions
    {
        TenantId = 1,
        LoginModes = [BridgeOptions.IdPassMode],
        AutoIssueApiKey = new AutoIssueApiKeyOptions
        {
            Enabled = true, ConnectionString = issuerConnection, EvidenceLogPath = evidencePath, HmacSecretHex = secretHex, CommandTimeoutSeconds = 10
        }
    };
    bridge.ConnectionAccess.Deny.UserIds.Add(46);

    // 起動時の検査: 別の DB ユーザーなら通り、読み取り用と同じなら拒否する。
    AutoIssueApiKeySetup.Validate(bridge, options);
    var same = new BridgeOptions { TenantId = 1, LoginModes = [BridgeOptions.IdPassMode], AutoIssueApiKey = new AutoIssueApiKeyOptions
    {
        Enabled = true, ConnectionString = options.UserConnectionString, EvidenceLogPath = evidencePath, HmacSecretHex = secretHex
    } };
    bool sameRejected = false;
    try { AutoIssueApiKeySetup.Validate(same, options); }
    catch (InvalidOperationException) { sameRejected = true; }
    if (!sameRejected)
    {
        throw new InvalidOperationException("読み取り用と同じ DB ユーザーを拒否しません。");
    }

    // 本体と同じ API 可否の判定に使う列の読み取り（型の変換を DBMS ごとに確かめる）。
    var permissions = new PleasanterApiAccessStore(factory, options);
    async Task<ApiAccessVerdict?> Verdict(int tenantId, int userId) => await permissions.FindAsync(tenantId, userId, CancellationToken.None) is { } facts
        ? ApiAccessRule.Evaluate(facts, DateTime.UtcNow, TimeZoneInfo.Utc)
        : null;
    ApiAccessVerdict?[] verdicts = [await Verdict(1, 43), await Verdict(1, 44), await Verdict(1, 47), await Verdict(2, 50), await Verdict(3, 51),
        await Verdict(3, 52), await Verdict(4, 53), await Verdict(5, 54), await Verdict(1, 99)];
    ApiAccessVerdict?[] expected = [ApiAccessVerdict.Allowed, ApiAccessVerdict.ApiDisabled, ApiAccessVerdict.Disabled, ApiAccessVerdict.TenantNotFound,
        ApiAccessVerdict.ApiDisabled, ApiAccessVerdict.Allowed, ApiAccessVerdict.ContractExpired, ApiAccessVerdict.ContractApiDisabled, null];
    if (!verdicts.SequenceEqual(expected))
    {
        throw new InvalidOperationException($"API 可否の判定が一致しません: {string.Join(",", verdicts)}");
    }

    DbmsNames.TryParse(dbms, out var issueDbms);
    var secret = KeyFingerprint.ParseSecret(secretHex)!;
    var keyStore = new AdoApiKeyStore(issueDbms, issuerConnection, 10);
    var core = new ApiKeyIssueCore(keyStore, new EvidenceLog(evidencePath, secret), secret, ConnectionFactory.Target(issueDbms, issuerConnection), "database-smoke");
    var issuer = new LoginApiKeyIssuer(bridge, store, new AccessGate(bridge, new PleasanterGroupStore(factory, options)), permissions, core,
        Microsoft.Extensions.Logging.Abstractions.NullLogger<LoginApiKeyIssuer>.Instance);
    async Task<AutoIssueStatus> Issue(int userId)
    {
        var login = await store.FindByIdAsync(1, userId, CancellationToken.None) ?? throw new InvalidOperationException("利用者がいません。");
        return (await issuer.IssueAsync(login, "login_local", "", "smoke", CancellationToken.None)).Status;
    }

    async Task<DateTime?> UpdatedTime(int userId)
    {
        await using var command = admin.CreateCommand();
        command.CommandText = $"SELECT {Quote("UpdatedTime")} FROM {Quote("Users")} WHERE {Quote("UserId")} = {userId}";
        return await command.ExecuteScalarAsync() is DateTime value ? value : null;
    }

    try
    {
        AutoIssueStatus[] statuses = [await Issue(43), await Issue(44), await Issue(46), await Issue(47), await Issue(48)];
        if (!statuses.SequenceEqual([AutoIssueStatus.Issued, AutoIssueStatus.Refused, AutoIssueStatus.Denied, AutoIssueStatus.Refused, AutoIssueStatus.AlreadyIssued]))
        {
            throw new InvalidOperationException($"自動発行の結果が一致しません: {string.Join(",", statuses)}");
        }

        var issued = await store.FindByIdAsync(1, 43, CancellationToken.None);
        var kept = await store.FindByIdAsync(1, 48, CancellationToken.None);
        if (issued?.ApiKey is not { Length: 128 } issuedKey || !issuedKey.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') || kept?.VerifyApiKey("smoke-existing-key") != true
            || (await store.FindByIdAsync(1, 44, CancellationToken.None))?.ApiKey is { Length: > 0 }
            || (await store.FindByIdAsync(1, 46, CancellationToken.None))?.ApiKey is { Length: > 0 })
        {
            throw new InvalidOperationException("発行したキーの形式、または発行しない利用者のキーが一致しません。");
        }

        // UpdatedTime は発行した行だけ DB の現在時刻になる。
        if (await UpdatedTime(43) is not { } stamped || stamped <= oldTime.AddDays(1) || await UpdatedTime(48) != oldTime || await UpdatedTime(44) != oldTime)
        {
            throw new InvalidOperationException("UpdatedTime の更新が一致しません。");
        }

        // 2 回目は既存のキーを使い、上書きしない。
        if (await Issue(43) != AutoIssueStatus.AlreadyIssued || (await store.FindByIdAsync(1, 43, CancellationToken.None))?.VerifyApiKey(issuedKey) != true)
        {
            throw new InvalidOperationException("既存のキーを上書きしました。");
        }

        // 台をまたぐ同時の発行（別の接続の条件付き UPDATE）は 1 件だけが書く。空文字のキーも空として扱う。
        var racers = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ =>
            new AdoApiKeyStore(issueDbms, issuerConnection, 10).TrySetAsync(1, 45, ApiKeyGenerator.Create(), CancellationToken.None)));
        if (racers.Count(r => r == 1) != 1 || racers.Sum() != 1)
        {
            throw new InvalidOperationException("同時の発行が 1 件になりません。");
        }

        // 証左: attempt と result の連鎖（seq・prev・mac）を検証でき、フィンガープリントだけを残し、キーの値と秘密は残さない。
        var evidence = await File.ReadAllTextAsync(evidencePath);
        if (EvidenceLog.Verify(evidencePath, secret) is not null || !evidence.Contains("\"phase\":\"attempt\"")
            || !evidence.Contains($"\"fingerprint\":\"{KeyFingerprint.Compute(secret, issuedKey)}\"") || !evidence.Contains("\"route\":\"login_local\"")
            || evidence.Contains(issuedKey) || evidence.Contains(secretHex, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("証左の内容が一致しません。");
        }
    }
    finally
    {
        File.Delete(evidencePath);
    }

    // 書き込み用は ApiKey・UpdatedTime 以外を更新できず、削除もできない。読み取り用は ApiKey を更新できない。
    async Task ExpectDenied(string connectionString, string sql, string what)
    {
        await using var connection = new PleasanterConnectionFactory(new RdsOptions { Dbms = dbms, UserConnectionString = connectionString }).Create();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand(); command.CommandText = sql;
        try { await command.ExecuteNonQueryAsync(); }
        catch (DbException e) when (dbms == "PostgreSQL" && e.SqlState == "42501" || dbms == "SQLServer" && e is Microsoft.Data.SqlClient.SqlException { Number: 229 or 230 } || dbms == "MySQL" && e is MySqlConnector.MySqlException { Number: 1142 or 1143 })
        {
            return;
        }

        throw new InvalidOperationException($"{what} が拒否されません。");
    }

    await ExpectDenied(issuerConnection, $"UPDATE {Quote("Users")} SET {Quote("LoginId")} = 'x' WHERE {Quote("UserId")} = 43", "書き込み用の ApiKey 以外の更新");
    await ExpectDenied(issuerConnection, $"DELETE FROM {Quote("Users")} WHERE {Quote("UserId")} = 43", "書き込み用の削除");
    await ExpectDenied(options.UserConnectionString, $"UPDATE {Quote("Users")} SET {Quote("ApiKey")} = NULL WHERE {Quote("UserId")} = 43", "読み取り用の ApiKey の更新");
}
