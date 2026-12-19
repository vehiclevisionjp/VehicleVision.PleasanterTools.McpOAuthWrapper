// 一括発行ツール（apikey-issuer）の実機試験。Pleasanter 1.5.10.0 の CodeDefiner で作った試験用 DB に対し、
// 実際の CLI（別プロセス）を、予行・実行・再実行・権限不足で動かして確かめる。
// 使い方: dotnet IntegrationTests.dll <workdir> <pg|mssql|mysql> <apikey-issuer.dll のパス>
// 前提: bash up.sh <workdir> <dbms> で環境を作ってある（新しい環境。テナント 9・10 に試験用の利用者を作る）。
using System.Data.Common;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;
using MySqlConnector;
using Npgsql;

Console.OutputEncoding = Encoding.UTF8;
var workdir = Path.GetFullPath(args[0]);
var kind = args[1];
var cliDll = Path.GetFullPath(args[2]);
Dictionary<string, string> ReadEnv(string path) => File.ReadAllLines(path).Where(l => l.Contains('=')).ToDictionary(l => l[..l.IndexOf('=')], l => l[(l.IndexOf('=') + 1)..]);
var secrets = ReadEnv(Path.Combine(workdir, "secrets.env"));
var dbPort = ReadEnv(Path.Combine(workdir, kind, "ports.env"))["DBPORT"];
var adminPassword = secrets["DB_ADMIN_PASSWORD"];
var runDir = Path.Combine(workdir, kind, "run");
Directory.CreateDirectory(runDir);

string RandomPassword() => "Aa1!" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));
string Connection(string user, string password) => kind switch
{
    "mssql" => $"Server=127.0.0.1,{dbPort};Database=Implem.Pleasanter;User ID={user};Password={password};Encrypt=True;TrustServerCertificate=True;Connect Timeout=10",
    "mysql" => $"Server=127.0.0.1;Port={dbPort};Database=Implem.Pleasanter;User ID={user};Password={password};Connection Timeout=10",
    _ => $"Host=127.0.0.1;Port={dbPort};Database=Implem.Pleasanter;Username={user};Password={password};Timeout=10;Search Path='\"Implem.Pleasanter\"'"
};
DbConnection Open(string connectionString)
{
    DbConnection c = kind switch { "mssql" => new SqlConnection(connectionString), "mysql" => new MySqlConnection(connectionString), _ => new NpgsqlConnection(connectionString) };
    c.Open();
    return c;
}
string Q(string name) => kind switch { "mssql" => $"[{name}]", "mysql" => $"`{name}`", _ => $"\"{name}\"" };
string Table(string name) => kind switch { "mssql" => $"dbo.{name}", "mysql" => $"`Implem.Pleasanter`.`{name}`", _ => $"\"Implem.Pleasanter\".\"{name}\"" };
string Cols(params string[] cols) => string.Join(", ", cols.Select(Q));

var admin = Open(Connection(kind switch { "mssql" => "sa", "mysql" => "root", _ => "postgres" }, adminPassword));
void Exec(DbConnection c, string sql, params (string, object?)[] ps)
{
    using var cmd = c.CreateCommand();
    cmd.CommandText = sql;
    foreach (var (n, v) in ps)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = n;
        p.Value = v ?? DBNull.Value;
        cmd.Parameters.Add(p);
    }

    cmd.ExecuteNonQuery();
}
List<object?[]> Query(DbConnection c, string sql)
{
    using var cmd = c.CreateCommand();
    cmd.CommandText = sql;
    using var r = cmd.ExecuteReader();
    var rows = new List<object?[]>();
    while (r.Read())
    {
        var row = new object?[r.FieldCount];
        for (var i = 0; i < r.FieldCount; i++)
        {
            row[i] = r.IsDBNull(i) ? null : r.GetValue(i);
        }

        rows.Add(row);
    }

    return rows;
}

var failures = 0;
void Check(bool condition, string name)
{
    Console.WriteLine($"[{kind}] {(condition ? "PASS" : "FAIL")} {name}");
    if (!condition)
    {
        failures++;
    }
}
bool Throws(DbConnection c, string sql)
{
    try
    {
        Exec(c, sql);
        return false;
    }
    catch (DbException)
    {
        return true;
    }
}

// ---- 試験用の資格情報（最小の権限）----
var readerPassword = RandomPassword();
var writerPassword = RandomPassword();
var updateOnlyPassword = RandomPassword();
void CreateAccount(string name, string password)
{
    switch (kind)
    {
        case "mssql":
            Exec(admin, $"CREATE LOGIN {name} WITH PASSWORD = '{password}', CHECK_POLICY = OFF");
            Exec(admin, $"CREATE USER {name} FOR LOGIN {name}");
            break;
        case "mysql":
            Exec(admin, $"CREATE USER '{name}'@'%' IDENTIFIED BY '{password}'");
            break;
        default:
            Exec(admin, $"CREATE ROLE {name} LOGIN PASSWORD '{password}'");
            Exec(admin, $"GRANT CONNECT ON DATABASE \"Implem.Pleasanter\" TO {name}");
            Exec(admin, $"GRANT USAGE ON SCHEMA \"Implem.Pleasanter\" TO {name}");
            break;
    }
}
string Who(string name) => kind == "mysql" ? $"'{name}'@'%'" : name;
void Grant(string privilege, string table, string name, params string[] columns)
    => Exec(admin, $"GRANT {privilege} ({Cols(columns)}) ON {Table(table)} TO {Who(name)}");

CreateAccount("vv215_reader", readerPassword);
Grant("SELECT", "Users", "vv215_reader", "TenantId", "UserId", "DeptId", "ApiKey", "Disabled", "Lockout", "LoginExpirationLimit", "LoginExpirationPeriod", "LastLoginTime", "UserSettings", "AllowApi", "TimeZone");
Grant("SELECT", "Tenants", "vv215_reader", "TenantId", "DisableApi", "ContractSettings", "ContractDeadline");
Grant("SELECT", "Groups", "vv215_reader", "GroupId", "TenantId", "Disabled");
Grant("SELECT", "GroupChildren", "vv215_reader", "GroupId", "ChildId");
Grant("SELECT", "GroupMembers", "vv215_reader", "GroupId", "DeptId", "UserId", "ChildGroup");
CreateAccount("vv215_writer", writerPassword);
Grant("SELECT", "Users", "vv215_writer", "TenantId", "UserId", "ApiKey");
Grant("UPDATE", "Users", "vv215_writer", "ApiKey", "UpdatedTime");
CreateAccount("vv215_updateonly", updateOnlyPassword);
Grant("UPDATE", "Users", "vv215_updateonly", "ApiKey", "UpdatedTime");

// ---- 試験データ（試験用に作るテナント。Pleasanter 本体の既定のテナント 1 には触れない）----
int Insert(string table, string idColumn, string keyColumn, string keyValue, params (string Column, object? Value)[] values)
{
    var names = string.Join(", ", values.Select(v => Q(v.Column)));
    var placeholders = string.Join(", ", values.Select((_, i) => "@p" + i));
    Exec(admin, $"INSERT INTO {Table(table)} ({names}) VALUES ({placeholders})", values.Select((v, i) => ("@p" + i, v.Value)).ToArray());
    var rows = Query(admin, $"SELECT {Q(idColumn)} FROM {Table(table)} WHERE {Q(keyColumn)} = '{keyValue}'");
    return Convert.ToInt32(rows.Single()[0]);
}
// テナントの ID は固定（9・10・11）。本体が 1 を明示して入れるため、採番に任せると衝突する。
int AddTenant(int id, string name, bool disableApi = false)
{
    var insert = $"INSERT INTO {Table("Tenants")} ({Cols("TenantId", "TenantName", "DisableApi", "Creator", "Updator")}) VALUES (@id, @name, @disableApi, 1, 1)";
    Exec(admin, kind == "mssql" ? $"SET IDENTITY_INSERT {Table("Tenants")} ON; {insert}; SET IDENTITY_INSERT {Table("Tenants")} OFF" : insert,
        ("@id", id), ("@name", "vv215-" + name), ("@disableApi", disableApi));
    return id;
}
var tenant = AddTenant(9, "main");
var otherTenantId = AddTenant(10, "other");
var noApiTenant = AddTenant(11, "noapi", disableApi: true);
var seededKeys = new Dictionary<string, string>();
int AddUser(string name, int? tenantId = null, int dept = 0, string? key = null, bool disabled = false, bool lockout = false,
    DateTime? expiry = null, string? settings = null, bool allowApi = false)
{
    var login = "vv215-" + name;
    if (key is not null)
    {
        seededKeys[name] = key;
    }

    return Insert("Users", "UserId", "LoginId", login,
        ("TenantId", tenantId ?? tenant), ("LoginId", login), ("Name", login), ("DeptId", dept), ("ApiKey", key), ("Disabled", disabled), ("Lockout", lockout),
        ("LoginExpirationLimit", expiry), ("UserSettings", settings), ("AllowApi", allowApi), ("Creator", 1), ("Updator", 1));
}
int AddGroup(string name, bool disabled = false)
    => Insert("Groups", "GroupId", "GroupName", "vv215-" + name, ("TenantId", tenant), ("GroupName", "vv215-" + name), ("Disabled", disabled), ("Creator", 1), ("Updator", 1));
void AddEdge(int parent, int child) => Exec(admin, $"INSERT INTO {Table("GroupChildren")} ({Cols("GroupId", "ChildId", "Creator", "Updator")}) VALUES ({parent}, {child}, 1, 1)");
void AddMember(int group, int dept, int user) => Exec(admin, $"INSERT INTO {Table("GroupMembers")} ({Cols("GroupId", "DeptId", "UserId", "Creator", "Updator")}) VALUES ({group}, {dept}, {user}, 1, 1)");

var existingKey = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(64));
var plain = AddUser("plain");
var hasKey = AddUser("haskey", key: existingKey);
var disabled = AddUser("disabled", disabled: true);
var locked = AddUser("locked", lockout: true);
var expired = AddUser("expired", expiry: new DateTime(2020, 1, 1));
var noApi = AddUser("noapi", settings: "{\"DisableApi\":true}");
var dept5 = AddUser("dept5", dept: 5);
var dept6 = AddUser("dept6", dept: 6);
var inG3 = AddUser("ing3");
var dept7 = AddUser("dept7", dept: 7);
var inCycle = AddUser("incycle");
var otherTenant = AddUser("othertenant", tenantId: otherTenantId);
// テナントの API 禁止は、利用者の AllowApi で上書きできる（本体の UserSettings.AllowApi と同じ。#388）。
var tenantBlocked = AddUser("tenantblocked", tenantId: noApiTenant);
var tenantAllowed = AddUser("tenantallowed", tenantId: noApiTenant, allowApi: true);
var g1 = AddGroup("g1"); var g2 = AddGroup("g2"); var g3 = AddGroup("g3"); var g5 = AddGroup("g5"); var g6 = AddGroup("g6");
AddEdge(g1, g2); AddEdge(g2, g3); AddEdge(g5, g6); AddEdge(g6, g5);
AddMember(g3, 0, inG3); AddMember(g2, 7, 0); AddMember(g5, 0, inCycle);

// ---- CLI の実行 ----
var auditPath = Path.Combine(runDir, "audit.log");
File.Delete(auditPath);
string WriteConfig(string name, string rules, int? tenantId = null)
{
    var path = Path.Combine(runDir, name + ".json");
    File.WriteAllText(path, $"{{ \"TenantId\": {tenantId ?? tenant}, \"ConnectionAccess\": {rules} }}");
    return path;
}
(int Exit, string Stdout, string Stderr) Run(string[] arguments, Dictionary<string, string?> env, string? stdin = null)
{
    var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true };
    psi.ArgumentList.Add(cliDll);
    foreach (var a in arguments)
    {
        psi.ArgumentList.Add(a);
    }

    foreach (var name in new[] { "APIKEY_ISSUER_READ_CONNECTION_STRING", "APIKEY_ISSUER_WRITE_CONNECTION_STRING", "APIKEY_ISSUER_DBMS", "APIKEY_ISSUER_CONFIG", "APIKEY_ISSUER_HMAC_SECRET_HEX" })
    {
        psi.Environment.Remove(name);
    }

    foreach (var (k, v) in env)
    {
        if (v is not null)
        {
            psi.Environment[k] = v;
        }
    }

    using var p = Process.Start(psi)!;
    if (stdin is not null)
    {
        p.StandardInput.Write(stdin);
    }

    p.StandardInput.Close();
    var stdout = p.StandardOutput.ReadToEndAsync();
    var stderr = p.StandardError.ReadToEndAsync();
    p.WaitForExit();
    return (p.ExitCode, stdout.Result, stderr.Result);
}
var dbmsName = kind switch { "mssql" => "SQLServer", "mysql" => "MySQL", _ => "PostgreSQL" };
// 監査（証左）の連鎖の印とキーのフィンガープリントに使う秘密。--audit-log には必須。
var hmacSecretHex = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
var readEnv = new Dictionary<string, string?>
{
    ["APIKEY_ISSUER_READ_CONNECTION_STRING"] = Connection("vv215_reader", readerPassword),
    ["APIKEY_ISSUER_HMAC_SECRET_HEX"] = hmacSecretHex
};
var bothEnv = new Dictionary<string, string?>(readEnv) { ["APIKEY_ISSUER_WRITE_CONNECTION_STRING"] = Connection("vv215_writer", writerPassword) };
string[] Issue(string config, params string[] more) => ["issue", "--dbms", dbmsName, "--config", config, ..more];
List<int> Targets(string stdout)
{
    var ids = new List<int>();
    var inTargets = false;
    foreach (var line in stdout.Split('\n'))
    {
        if (line.StartsWith("Targets:", StringComparison.Ordinal))
        {
            inTargets = true;
            continue;
        }

        if (inTargets)
        {
            var m = Regex.Match(line, @"^  user (\d+)$");
            if (!m.Success)
            {
                break;
            }

            ids.Add(int.Parse(m.Groups[1].Value));
        }
    }

    return ids;
}
string KeyOf(int userId) => Query(admin, $"SELECT {Q("ApiKey")} FROM {Table("Users")} WHERE {Q("UserId")} = {userId}").Single()[0] as string ?? "";
string RowState(int userId)
{
    var r = Query(admin, $"SELECT {Q("Ver")}, {Q("Updator")}, {Q("Name")} FROM {Table("Users")} WHERE {Q("UserId")} = {userId}").Single();
    return string.Join("|", r);
}
DateTime UpdatedTimeOf(int userId) => Convert.ToDateTime(Query(admin, $"SELECT {Q("UpdatedTime")} FROM {Table("Users")} WHERE {Q("UserId")} = {userId}").Single()[0]);
bool IsAscii(string s) => s.All(c => c is '\n' or '\r' or (>= ' ' and <= '~'));
var hex128 = new Regex("^[0-9a-f]{128}$");

var none = WriteConfig("none", "{}");
// 1. 予行（読み取り用の資格情報だけ）
var dry = Run(Issue(none), readEnv);
var expectedAll = new List<int> { plain, dept5, dept6, inG3, dept7, inCycle };
Check(dry.Exit == 0, "予行は読み取り用の資格情報だけで成功する");
Check(Targets(dry.Stdout).SequenceEqual(expectedAll), "予行の対象は有効・未発行・API 可の利用者だけ（無効・ロック・期限切れ・API 禁止・既存のキー・他テナントを除く）");
Check(Query(admin, $"SELECT COUNT(*) FROM {Table("Users")} WHERE {Q("TenantId")} = {tenant} AND ({Q("ApiKey")} IS NOT NULL AND {Q("ApiKey")} <> '')").Single()[0]!.ToString() == "1", "予行は何も書かない（キーがあるのは最初の 1 人だけ）");
Check(IsAscii(dry.Stdout + dry.Stderr), "予行の出力は ASCII だけ");
Check(Targets(Run(Issue(WriteConfig("noapi", "{}", noApiTenant)), readEnv).Stdout).SequenceEqual([tenantAllowed]), "テナントの API 禁止は AllowApi の利用者だけが上書きでき、ほかの利用者は対象外");

// 2. 入れ子のグループ・組織・拒否優先
Check(Targets(Run(Issue(WriteConfig("g1b", "{ \"Allow\": { \"GroupIds\": [" + g1 + "] } }")), readEnv).Stdout).SequenceEqual([inG3, dept7]), "許可のグループ G1 に、孫グループの利用者と、子グループの組織経由の利用者が入る");
Check(Targets(Run(Issue(WriteConfig("g1deny", "{ \"Allow\": { \"GroupIds\": [" + g1 + "] }, \"Deny\": { \"GroupIds\": [" + g3 + "] } }")), readEnv).Stdout).SequenceEqual([dept7]), "子グループの拒否が親グループの許可に勝つ");
Check(Targets(Run(Issue(WriteConfig("cycle", "{ \"Allow\": { \"GroupIds\": [" + g5 + "] } }")), readEnv).Stdout).SequenceEqual([inCycle]), "グループの循環があっても止まって判定できる");
Check(Targets(Run(Issue(WriteConfig("dept", "{ \"Allow\": { \"DeptIds\": [5, 6] }, \"Deny\": { \"DeptIds\": [6] } }")), readEnv).Stdout).SequenceEqual([dept5]), "組織の許可と拒否（拒否が勝つ）");
Check(Targets(Run(Issue(WriteConfig("user", "{ \"Deny\": { \"UserIds\": [" + plain + "] } }")), readEnv).Stdout).SequenceEqual(expectedAll.Where(i => i != plain)), "利用者 ID の拒否");

// 3. 実行の安全装置
var before = new Dictionary<int, string>(expectedAll.Concat([hasKey]).Select(i => KeyValuePair.Create(i, RowState(i))));
var beforeUpdated = expectedAll.Concat([hasKey]).ToDictionary(i => i, UpdatedTimeOf);
var g1Config = WriteConfig("g1c", "{ \"Allow\": { \"GroupIds\": [" + g1 + "] } }");
var noWrite = Run(Issue(g1Config, "--execute", "--expect-count", "2", "--audit-log", auditPath), readEnv);
Check(noWrite.Exit == 2, "実行には書き込み用の資格情報が必須（使い方の誤り 2）");
var mismatch = Run(Issue(g1Config, "--execute", "--expect-count", "3", "--audit-log", auditPath), bothEnv);
Check(mismatch.Exit == 1 && KeyOf(inG3) == "" && KeyOf(dept7) == "", "件数の不一致では何も書かない");

// 4. 実行（グループ G1 の 2 人だけ）
var exec = Run(Issue(g1Config, "--execute", "--expect-count", "2", "--audit-log", auditPath), bothEnv);
Check(exec.Exit == 0, "実行が成功する");
Check(hex128.IsMatch(KeyOf(inG3)) && hex128.IsMatch(KeyOf(dept7)) && KeyOf(inG3) != KeyOf(dept7), "発行したキーは 128 文字の小文字の 16 進で、人ごとに違う");
Check(new[] { plain, dept5, dept6, inCycle, disabled, locked, expired, noApi, otherTenant }.All(i => KeyOf(i) == ""), "対象外の利用者には発行しない");
Check(KeyOf(hasKey) == existingKey, "既存のキーを上書きしない");
Check(RowState(inG3) == before[inG3] && RowState(dept7) == before[dept7], "ApiKey・UpdatedTime 以外の列（Ver・Updator・Name）は変わらない");
Check(UpdatedTimeOf(inG3) > beforeUpdated[inG3] && UpdatedTimeOf(dept7) > beforeUpdated[dept7] && UpdatedTimeOf(hasKey) == beforeUpdated[hasKey] && UpdatedTimeOf(plain) == beforeUpdated[plain], "発行した行だけ UpdatedTime が DB の現在時刻になる");
var all = exec.Stdout + exec.Stderr + File.ReadAllText(auditPath);
Check(!all.Contains(KeyOf(inG3)) && !all.Contains(KeyOf(dept7)) && !all.Contains(existingKey), "キーを画面・ログ・監査に出さない");
Check(!all.Contains(readerPassword) && !all.Contains(writerPassword) && !all.Contains(hmacSecretHex), "資格情報と秘密を出力に出さない");
var audit = File.ReadAllLines(auditPath);
var runLines = audit.SkipWhile(l => !l.Contains("\"event\":\"run-start\"") || !l.Contains("\"targetCount\":2,\"expectCount\":2")).ToList();
Check(runLines.Count(l => l.Contains("\"phase\":\"attempt\"")) == 2 && runLines.Count(l => l.Contains("\"outcome\":\"Issued\"") && l.Contains("\"columns\":[\"ApiKey\",\"UpdatedTime\"]")) == 2
    && runLines.Any(l => l.Contains("\"event\":\"run-end\"")) && audit.All(l => l.Contains("\"route\":\"admin_tool\"") && l.Contains("\"actor\":") && l.Contains("\"seq\":") && l.Contains("\"mac\":")),
    "監査に実行者・経路・発行前後の 2 行・書いた列が残り、行ごとに連鎖の印がある");
Check(IsAscii(exec.Stdout + exec.Stderr + string.Concat(audit)), "実行の出力と監査は ASCII だけ");

// 5. 繰り返しても安全
var repeat = Run(Issue(g1Config, "--execute", "--expect-count", "0", "--audit-log", auditPath), bothEnv);
Check(repeat.Exit == 0 && Targets(repeat.Stdout).Count == 0, "同じ条件で繰り返すと対象は 0 件で、何も変わらない");
var restExec = Run(Issue(none, "--execute", "--expect-count", "4", "--audit-log", auditPath), bothEnv);
Check(restExec.Exit == 0 && new[] { plain, dept5, dept6, inCycle }.All(i => hex128.IsMatch(KeyOf(i))), "続けて全員を対象にすると、残りの 4 人だけに発行する");

// 6. 本体の「API キーの削除」で消した利用者は、次の実行で再発行される。拒否リストで除く
Exec(admin, $"UPDATE {Table("Users")} SET {Q("ApiKey")} = '' WHERE {Q("UserId")} = {plain}");
Check(Targets(Run(Issue(none), readEnv).Stdout).SequenceEqual([plain]), "削除したキー（空）の利用者は、次の予行で再び対象になる");
Check(Targets(Run(Issue(WriteConfig("excl", "{ \"Deny\": { \"UserIds\": [" + plain + "] } }")), readEnv).Stdout).Count == 0, "拒否リストに入れると再発行の対象から外れる");
Exec(admin, $"UPDATE {Table("Users")} SET {Q("ApiKey")} = NULL WHERE {Q("UserId")} = {plain}");
Check(Targets(Run(Issue(none), readEnv).Stdout).SequenceEqual([plain]), "ApiKey が NULL の利用者も対象になる");

// 7. 標準入力と JSON
var viaStdin = Run(Issue(none, "--write-connection-stdin", "--json"), readEnv, Connection("vv215_writer", writerPassword) + "\n");
Check(viaStdin.Exit == 0 && viaStdin.Stdout.TrimEnd().StartsWith("{\"command\":\"issue\",\"ok\":true,\"exitCode\":0", StringComparison.Ordinal) && IsAscii(viaStdin.Stdout), "--json は 1 つの JSON を出す");

// 8. 権限（最小の権限が本当に最小で、かつ足りること）
using (var writer = Open(Connection("vv215_writer", writerPassword)))
{
    Check(Throws(writer, $"SELECT {Q("Password")} FROM {Table("Users")}"), "書き込み用は Password 列を読めない");
    Check(Throws(writer, $"UPDATE {Table("Users")} SET {Q("Name")} = 'x' WHERE {Q("UserId")} = {plain}"), "書き込み用は ApiKey 以外の列を更新できない");
    Check(Throws(writer, $"SELECT COUNT(*) FROM {Table("GroupMembers")}"), "書き込み用はグループの表を読めない");
    Check(Throws(writer, $"DELETE FROM {Table("Users")} WHERE {Q("UserId")} = {plain}"), "書き込み用は行を削除できない");
}

using (var reader = Open(Connection("vv215_reader", readerPassword)))
{
    Check(Throws(reader, $"UPDATE {Table("Users")} SET {Q("ApiKey")} = 'x' WHERE {Q("UserId")} = {plain}"), "読み取り用は ApiKey を更新できない");
    Check(Throws(reader, $"SELECT {Q("Password")} FROM {Table("Users")}"), "読み取り用は Password 列を読めない");
}

var updateOnlyEnv = new Dictionary<string, string?>(readEnv) { ["APIKEY_ISSUER_WRITE_CONNECTION_STRING"] = Connection("vv215_updateonly", updateOnlyPassword) };
var noSelect = Run(Issue(none, "--execute", "--expect-count", "1", "--audit-log", auditPath), updateOnlyEnv);
Check(noSelect.Exit == 1 && KeyOf(plain) == "" && noSelect.Stdout.Contains("Failed: 1", StringComparison.Ordinal), "UPDATE の権限だけでは条件付き UPDATE が失敗する（WHERE が読む列の SELECT も要る）");
Check(!(noSelect.Stdout + noSelect.Stderr).Contains("vv215_updateonly") && !(noSelect.Stdout + noSelect.Stderr).Contains(updateOnlyPassword), "失敗しても接続文字列・資格情報・例外の文言を出さない");

var writerOnlyRead = Run(Issue(none), new Dictionary<string, string?> { ["APIKEY_ISSUER_WRITE_CONNECTION_STRING"] = Connection("vv215_writer", writerPassword) });
Check(writerOnlyRead.Exit == 1 && writerOnlyRead.Stderr.Contains("Reading the database failed", StringComparison.Ordinal), "書き込み用だけでは対象を読めない（読み取り用が別に要る）");

// 9. 最後に残りの利用者へ発行して、全体の状態を確かめる
var last = Run(Issue(none, "--execute", "--expect-count", "1", "--audit-log", auditPath), bothEnv);
Check(last.Exit == 0 && hex128.IsMatch(KeyOf(plain)), "削除（NULL）された利用者へ再発行できる");
var distinct = Query(admin, $"SELECT {Q("ApiKey")} FROM {Table("Users")} WHERE {Q("TenantId")} = {tenant} AND {Q("ApiKey")} IS NOT NULL AND {Q("ApiKey")} <> ''").Select(r => (string)r[0]!).ToList();
Check(distinct.Count == 7 && distinct.Distinct().Count() == 7, "発行済みの 7 人のキーはすべて違う");

Console.WriteLine($"[{kind}] {(failures == 0 ? "ALL PASSED" : failures + " FAILED")}");
return failures == 0 ? 0 : 1;
