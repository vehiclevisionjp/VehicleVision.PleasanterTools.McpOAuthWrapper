using System.Text.Json;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;
using static VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Tests.CliHarness;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Tests;

public sealed class CliTests
{
    private const string WriteVariable = "APIKEY_ISSUER_WRITE_CONNECTION_STRING";

    private static CliHarness Standard()
        => new([User(1), User(2), User(3, hasKey: true), User(4, disabled: true), User(5, lockout: true), User(6, tenant: 2)]);

    [Fact]
    public async Task 予行は件数と利用者IDを出しキーを作らず書き込まない()
    {
        using var h = Standard();
        var exit = await h.RunAsync(h.Issue());
        Assert.Equal(0, exit);
        Assert.Equal(0, h.Store.Calls);
        Assert.Contains("Targets: 2", h.Stdout.ToString());
        Assert.Contains("  user 1", h.Stdout.ToString());
        Assert.Contains("  user 2", h.Stdout.ToString());
        Assert.Contains("--execute --expect-count 2", h.Stdout.ToString());
        Assert.False(File.Exists(h.AuditPath));
    }

    [Fact]
    public async Task 予行は書き込み用の資格情報を要求しない()
    {
        using var h = Standard();
        Assert.False(h.Variables.ContainsKey(WriteVariable));
        Assert.Equal(0, await h.RunAsync(h.Issue()));
    }

    [Fact]
    public async Task 実行には件数の確認と監査ログの指定が必須()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        Assert.Equal(2, await h.RunAsync(h.Issue("--execute")));
        Assert.Equal(2, await h.RunAsync(h.Issue("--execute", "--expect-count", "2")));
        Assert.Equal(2, await h.RunAsync(h.Issue("--expect-count", "2")));
        Assert.Equal(0, h.Store.Calls);
    }

    [Fact]
    public async Task 実行には書き込み用の資格情報が必須()
    {
        using var h = Standard();
        Assert.Equal(2, await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.AuditPath)));
        Assert.Equal(0, h.Store.Calls);
    }

    [Fact]
    public async Task 件数が違えば何も書かず1で終わる()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        var exit = await h.RunAsync(h.Issue("--execute", "--expect-count", "5", "--audit-log", h.AuditPath));
        Assert.Equal(1, exit);
        Assert.Equal(0, h.Store.Calls);
        Assert.Contains("\"event\":\"aborted\"", h.AuditText);
        Assert.Contains("Nothing was written", h.Stderr.ToString());
    }

    [Fact]
    public async Task 実行は対象だけに発行しキーを画面と監査に出さない()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret-host;Password=WRITE-SECRET";
        var exit = await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.AuditPath));
        Assert.Equal(0, exit);
        var written = ((FakeStore)h.Store).Written;
        Assert.Equal([1, 2], written.Select(w => w.UserId));
        Assert.All(written, w => Assert.Matches(KeyPattern, w.Key));
        Assert.Equal(2, written.Select(w => w.Key).Distinct().Count());
        var everything = h.Stdout + h.Stderr.ToString() + h.AuditText;
        foreach (var (_, key) in written)
        {
            Assert.DoesNotContain(key, everything);
        }

        Assert.DoesNotContain("WRITE-SECRET", everything);
        Assert.DoesNotContain("READ-SECRET", everything);
        // 証左はログイン中の自動発行と同じ連鎖（seq・prev・mac）。1 件ごとに attempt と result の 2 行。
        var lines = h.AuditText.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.All(lines, l => Assert.Contains("\"route\":\"admin_tool\"", l));
        Assert.All(lines, l => Assert.Contains("\"actor\":\"tester\"", l));
        Assert.Contains("\"event\":\"run-start\"", lines[0]);
        Assert.Contains("\"time\":\"2026-11-30T12:00:00.0000000Z\"", lines[0]);
        Assert.Equal(2, lines.Count(l => l.Contains("\"phase\":\"attempt\"")));
        Assert.Equal(2, lines.Count(l => l.Contains("\"outcome\":\"Issued\"")));
        Assert.Contains("\"event\":\"run-end\"", lines[^1]);
        Assert.Null(ApiKeyIssuance.EvidenceLog.Verify(h.AuditPath, HmacSecret));
        Assert.True(IsAscii(h.AuditText));
    }

    [Fact]
    public async Task 繰り返しても安全で既にキーがあれば飛ばす()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        // 予行のあとに利用者 2 が自分でキーを作った、という状況。
        h.Store = new FakeStore([2]);
        var exit = await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.AuditPath));
        Assert.Equal(0, exit);
        Assert.Equal([1], ((FakeStore)h.Store).Written.Select(w => w.UserId));
        Assert.Contains("Skipped (already has a key): 1", h.Stdout.ToString());
        Assert.Contains("\"outcome\":\"AlreadyIssued\"", h.AuditText);
    }

    [Fact]
    public async Task 発行したキーのフィンガープリントを監査に残す()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        const string secretHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        h.Variables["APIKEY_ISSUER_HMAC_SECRET_HEX"] = secretHex;
        var exit = await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.AuditPath));
        Assert.Equal(0, exit);
        var secret = Convert.FromHexString(secretHex);
        foreach (var (userId, key) in ((FakeStore)h.Store).Written)
        {
            var line = h.AuditText.Split('\n').Single(l => l.Contains("\"outcome\":\"Issued\"") && l.Contains($"\"userId\":{userId},"));
            Assert.Contains($"\"fingerprint\":\"{KeyFingerprint.Compute(secret, key)}\"", line);
            Assert.DoesNotContain(key, h.AuditText);
        }

        Assert.DoesNotContain(secretHex, h.Stdout + h.Stderr.ToString() + h.AuditText);
    }

    [Fact]
    public async Task 監査ログには秘密が必須で無ければ使い方の誤りで何も書かない()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        h.Variables.Remove("APIKEY_ISSUER_HMAC_SECRET_HEX");
        Assert.Equal(2, await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.AuditPath)));
        Assert.Equal(0, h.Store.Calls);
        Assert.False(File.Exists(h.AuditPath));
    }

    [Fact]
    public async Task 短い秘密は使い方の誤りで何も書かない()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        h.Variables["APIKEY_ISSUER_HMAC_SECRET_HEX"] = "abcd";
        Assert.Equal(2, await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.AuditPath)));
        Assert.Equal(0, h.Store.Calls);
        Assert.DoesNotContain("abcd", h.Stderr.ToString());
    }

    [Fact]
    public async Task 失敗した利用者を記録し終了コード1で例外の文言を出さない()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        h.Store = new FakeStore([], failing: [1]);
        var exit = await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.AuditPath));
        Assert.Equal(1, exit);
        Assert.Equal([2], ((FakeStore)h.Store).Written.Select(w => w.UserId));
        var everything = h.Stdout + h.Stderr.ToString() + h.AuditText;
        Assert.DoesNotContain("SECRET-MESSAGE", everything);
        Assert.DoesNotContain("secret-host", everything);
        Assert.Contains("\"event\":\"failed\"", h.AuditText);
        Assert.Contains("\"errorType\":\"InvalidOperationException\"", h.AuditText);
        Assert.Contains("Failed: 1", h.Stdout.ToString());
    }

    [Fact]
    public async Task 監査ログを開けなければ更新しない()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        // ディレクトリはファイルとして開けない。
        var exit = await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.WorkDir));
        Assert.Equal(1, exit);
        Assert.Equal(0, h.Store.Calls);
    }

    [Fact]
    public async Task 中断の要求があれば更新せず130で終わる()
    {
        using var h = Standard();
        h.Variables[WriteVariable] = "Server=write-secret";
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        var exit = await h.RunAsync(h.Issue("--execute", "--expect-count", "2", "--audit-log", h.AuditPath, "--json"), cancellation.Token);
        Assert.Equal(130, exit);
        Assert.Equal(0, h.Store.Calls);
        using var json = JsonDocument.Parse(h.Stdout.ToString());
        Assert.Equal(2, json.RootElement.GetProperty("notProcessed").GetInt32());
    }

    [Fact]
    public async Task 除外の内訳を件数で出す()
    {
        var past = new DateTime(2026, 1, 1);
        var users = new[]
        {
            User(1), User(2, hasKey: true), User(3, disabled: true), User(4, lockout: true),
            User(5, expiry: past), User(6, period: 30, last: new DateTime(2026, 10, 1)),
            User(7, settings: "{\"DisableApi\":true}"), User(8, settings: "{\"DisableApi\":false}"),
            User(9, settings: "not json"), User(10), User(11, period: 30, last: new DateTime(2026, 11, 25)),
            User(12, settings: "{\"DisableApi\":\"true\"}")
        };
        using var h = new CliHarness(users, "{ \"TenantId\": 1, \"ConnectionAccess\": { \"Deny\": { \"UserIds\": [10] } } }");
        var exit = await h.RunAsync(h.Issue("--json"));
        Assert.Equal(0, exit);
        using var json = JsonDocument.Parse(h.Stdout.ToString());
        var root = json.RootElement;
        // 壊れた UserSettings は本体と同じく既定値（禁止しない）として扱う（#388）。
        Assert.Equal([1, 8, 9, 11], root.GetProperty("targetUserIds").EnumerateArray().Select(e => e.GetInt32()));
        var excluded = root.GetProperty("excluded");
        Assert.Equal(1, excluded.GetProperty("hasApiKey").GetInt32());
        Assert.Equal(1, excluded.GetProperty("disabled").GetInt32());
        Assert.Equal(1, excluded.GetProperty("lockout").GetInt32());
        Assert.Equal(2, excluded.GetProperty("loginExpired").GetInt32());
        Assert.Equal(2, excluded.GetProperty("apiDisabled").GetInt32());
        Assert.Equal(1, excluded.GetProperty("ruleDenied").GetInt32());
        Assert.Equal(12, root.GetProperty("totalUsers").GetInt32());
    }

    [Fact]
    public async Task テナントのAPI禁止は利用者のAllowApiで上書きでき契約とテナントの行も確かめる()
    {
        var users = new[] { User(1), User(2, allowApi: true) };
        using var h = new CliHarness(users);
        h.Directory.Tenant = new TenantRow(true, null, null);
        Assert.Equal(0, await h.RunAsync(h.Issue("--json")));
        using (var json = JsonDocument.Parse(h.Stdout.ToString()))
        {
            Assert.Equal([2], json.RootElement.GetProperty("targetUserIds").EnumerateArray().Select(e => e.GetInt32()));
            Assert.Equal(1, json.RootElement.GetProperty("excluded").GetProperty("apiDisabled").GetInt32());
        }

        foreach (var (tenant, name) in new[] { (new TenantRow(false, "{\"Api\":false}", null), "contractApiDisabled"),
            (new TenantRow(false, null, new DateTime(2026, 1, 1)), "contractExpired") })
        {
            using var other = new CliHarness(users);
            other.Directory.Tenant = tenant;
            Assert.Equal(0, await other.RunAsync(other.Issue("--json")));
            using var json = JsonDocument.Parse(other.Stdout.ToString());
            Assert.Empty(json.RootElement.GetProperty("targetUserIds").EnumerateArray());
            Assert.Equal(2, json.RootElement.GetProperty("excluded").GetProperty(name).GetInt32());
        }
    }

    [Fact]
    public async Task テナントの行がない既定テナントの利用者も発行の対象になる()
    {
        using var h = new CliHarness([User(1), User(2, allowApi: true)]);
        h.Directory.Tenant = null;
        Assert.Equal(0, await h.RunAsync(h.Issue("--json")));
        using var json = JsonDocument.Parse(h.Stdout.ToString());
        Assert.Equal([1, 2], json.RootElement.GetProperty("targetUserIds").EnumerateArray().Select(e => e.GetInt32()));
        Assert.False(json.RootElement.GetProperty("excluded").TryGetProperty("tenantNotFound", out _));
    }

    [Fact]
    public async Task 許可と拒否のリストで対象を絞る()
    {
        var users = new[] { User(1, dept: 5), User(2, dept: 5), User(3, dept: 6), User(4) };
        using var h = new CliHarness(users,
            "{ \"TenantId\": 1, \"ConnectionAccess\": { \"Allow\": { \"DeptIds\": [5] }, \"Deny\": { \"UserIds\": [2] } } }");
        Assert.Equal(0, await h.RunAsync(h.Issue("--json")));
        using var json = JsonDocument.Parse(h.Stdout.ToString());
        Assert.Equal([1], json.RootElement.GetProperty("targetUserIds").EnumerateArray().Select(e => e.GetInt32()));
        Assert.Equal(0, h.Directory.GroupReads);
    }

    [Fact]
    public async Task 入れ子のグループの規則で対象を絞る()
    {
        // 利用者 1 は子グループ 3、利用者 2 は組織 7 経由でグループ 4（親は 1）、利用者 3 はどこにも属さない。
        var groups = new GroupDirectory(
            [new GroupEdge(2, 3), new GroupEdge(1, 2), new GroupEdge(1, 4)],
            [],
            [(3, 0, 1), (4, 7, 0)]);
        var users = new[] { User(1), User(2, dept: 7), User(3) };
        using var h = new CliHarness(users, "{ \"TenantId\": 1, \"ConnectionAccess\": { \"Allow\": { \"GroupIds\": [1] } } }", groups: groups);
        Assert.Equal(0, await h.RunAsync(h.Issue("--json")));
        using var json = JsonDocument.Parse(h.Stdout.ToString());
        Assert.Equal([1, 2], json.RootElement.GetProperty("targetUserIds").EnumerateArray().Select(e => e.GetInt32()));
        Assert.Equal(1, h.Directory.GroupReads);
    }

    [Theory]
    [InlineData("--dbms=PostgreSQL")]
    [InlineData("-dbms:PostgreSQL")]
    [InlineData("/dbms:PostgreSQL")]
    [InlineData("--DBMS=postgresql")]
    public async Task 引数の3書式と大文字小文字を受け付ける(string dbms)
    {
        using var h = Standard();
        Assert.Equal(0, await h.RunAsync(["issue", dbms, "/config", h.ConfigPath, "-tenant-id=1"]));
    }

    [Fact]
    public async Task 値を取るオプションの次のトークンは絶対パスでも値として取る()
    {
        using var h = Standard();
        Assert.Equal(0, await h.RunAsync(["issue", "--dbms", "MySQL", "--config", h.ConfigPath, "--tenant-id", "1"]));
    }

    [Fact]
    public async Task 未知のオプションは使い方の誤りで値を出さない()
    {
        using var h = Standard();
        var exit = await h.RunAsync(h.Issue("--write-connection=Password=TOP-SECRET"));
        Assert.Equal(2, exit);
        Assert.Contains("Unknown option: --write-connection", h.Stderr.ToString());
        Assert.DoesNotContain("TOP-SECRET", h.Stderr.ToString());
        Assert.Contains("Run 'apikey-issuer --help' for usage.", h.Stderr.ToString());
    }

    [Theory]
    [InlineData("--tenant-id", "0")]
    [InlineData("--tenant-id", "abc")]
    [InlineData("--dbms", "Oracle")]
    public async Task 不正な値は使い方の誤り(string name, string value)
    {
        using var h = Standard();
        var args = new[] { "issue", "--dbms", "PostgreSQL", "--config", h.ConfigPath, name, value };
        // 後ろの指定が前を重複させるため、対象のオプションだけにする。
        args = name == "--dbms"
            ? ["issue", "--dbms", value, "--config", h.ConfigPath]
            : ["issue", "--dbms", "PostgreSQL", "--config", h.ConfigPath, name, value];
        Assert.Equal(2, await h.RunAsync(args));
    }

    [Fact]
    public async Task オプションの重複と値の欠落は使い方の誤り()
    {
        using var h = Standard();
        Assert.Equal(2, await h.RunAsync(h.Issue("--tenant-id", "1", "--tenant-id", "1")));
        Assert.Equal(2, await h.RunAsync(["issue", "--dbms", "PostgreSQL", "--config"]));
        Assert.Equal(2, await h.RunAsync(["issue", "--dbms", "--config", h.ConfigPath]));
        Assert.Equal(2, await h.RunAsync(h.Issue("--execute=true")));
    }

    [Fact]
    public async Task 使い方の誤りもjsonの枠で出す()
    {
        using var h = Standard();
        var exit = await h.RunAsync(["issue", "--json", "--bogus"]);
        Assert.Equal(2, exit);
        using var json = JsonDocument.Parse(h.Stdout.ToString());
        Assert.False(json.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal(2, json.RootElement.GetProperty("exitCode").GetInt32());
        Assert.Equal("Usage", json.RootElement.GetProperty("errors")[0].GetProperty("code").GetString());
    }

    [Fact]
    public async Task 引数のないときとコマンド違いは2()
    {
        using var h = Standard();
        Assert.Equal(2, await h.RunAsync([]));
        Assert.Equal(2, await h.RunAsync(["bogus"]));
        Assert.Equal(2, await h.RunAsync(["completion"]));
        Assert.Equal(2, await h.RunAsync(["completion", "fish"]));
    }

    [Fact]
    public async Task 資格情報は標準入力から受けられる()
    {
        using var h = Standard();
        h.Variables.Clear();
        h.Stdin = "Server=stdin-secret-host;Password=STDIN-SECRET\n";
        Assert.Equal(0, await h.RunAsync(h.Issue("--read-connection-stdin")));
        Assert.DoesNotContain("STDIN-SECRET", h.Stdout + h.Stderr.ToString());
    }

    [Fact]
    public async Task 読み取り用が無ければ書き込み用で読み警告する()
    {
        using var h = Standard();
        h.Variables.Clear();
        h.Variables[WriteVariable] = "Server=w";
        Assert.Equal(0, await h.RunAsync(h.Issue()));
        Assert.Contains("[WARN]", h.Stderr.ToString());
    }

    [Fact]
    public async Task 読み取りと書き込みの標準入力は同時に指定できない()
    {
        using var h = Standard();
        h.Stdin = "x\n";
        Assert.Equal(2, await h.RunAsync(h.Issue("--read-connection-stdin", "--write-connection-stdin")));
    }

    [Fact]
    public async Task 設定ファイルの誤りは2で値を出さない()
    {
        using var h = new CliHarness([User(1)], "{ \"ConnectionAccess\": { \"Deny\": { \"UserIds\": [0] } } }");
        Assert.Equal(2, await h.RunAsync(h.Issue("--tenant-id", "1")));
        File.WriteAllText(h.ConfigPath, "{ \"TenantId\": 1, \"accessrules\": { \"Deny\": { \"UserIds\": [10] } } }");
        Assert.Equal(2, await h.RunAsync(h.Issue("--tenant-id", "1")));
        File.WriteAllText(h.ConfigPath, "{ broken");
        Assert.Equal(2, await h.RunAsync(h.Issue("--tenant-id", "1")));
        Assert.Equal(2, await h.RunAsync(["issue", "--dbms", "PostgreSQL", "--config", Path.Combine(h.WorkDir, "none.json")]));
    }

    [Fact]
    public async Task 設定ファイルにテナントがなく引数もなければ2()
    {
        using var h = new CliHarness([User(1)], "{}");
        Assert.Equal(2, await h.RunAsync(h.Issue()));
    }

    [Fact]
    public async Task 出力はASCIIだけで色は端末のときだけ出る()
    {
        using var h = Standard();
        Assert.Equal(0, await h.RunAsync(h.Issue()));
        Assert.True(IsAscii(h.Stdout.ToString()));
        Assert.DoesNotContain('\u001b', h.Stdout.ToString());

        using var tty = Standard();
        tty.StdoutIsTerminal = true;
        await tty.RunAsync(tty.Issue());
        Assert.Contains("\u001b[32m[OK]\u001b[0m", tty.Stdout.ToString());

        using var noColor = Standard();
        noColor.StdoutIsTerminal = true;
        noColor.Variables["NO_COLOR"] = "1";
        await noColor.RunAsync(noColor.Issue());
        Assert.DoesNotContain('\u001b', noColor.Stdout.ToString());
        Assert.Contains("[OK] Dry run finished", noColor.Stdout.ToString());
    }

    [Fact]
    public async Task 非ASCIIの入力は表示で置き換える()
    {
        using var h = Standard();
        var exit = await h.RunAsync(["bogus-コマンド"]);
        Assert.Equal(2, exit);
        Assert.True(IsAscii(h.Stderr.ToString()));
    }

    [Fact]
    public async Task ヘルプとバージョンは標準出力へ出して0()
    {
        using var h = Standard();
        Assert.Equal(0, await h.RunAsync(["--help"]));
        Assert.Contains("Usage:", h.Stdout.ToString());
        Assert.Empty(h.Stderr.ToString());
        Assert.True(IsAscii(h.Stdout.ToString()));
        foreach (var form in new[] { "-h", "-?", "/?", "issue -h" })
        {
            using var other = Standard();
            Assert.Equal(0, await other.RunAsync(form.Split(' ')));
            Assert.Contains("Usage:", other.Stdout.ToString());
        }

        using var version = Standard();
        Assert.Equal(0, await version.RunAsync(["--version"]));
        Assert.StartsWith("apikey-issuer ", version.Stdout.ToString());
        using var versionJson = Standard();
        await versionJson.RunAsync(["--version", "--json"]);
        Assert.Equal("version", JsonDocument.Parse(versionJson.Stdout.ToString()).RootElement.GetProperty("command").GetString());
    }

    [Theory]
    [InlineData("bash", "complete -F")]
    [InlineData("zsh", "bashcompinit")]
    [InlineData("powershell", "Register-ArgumentCompleter")]
    public async Task 補完のスクリプトを標準出力へ出す(string shell, string expected)
    {
        using var h = Standard();
        Assert.Equal(0, await h.RunAsync(["completion", shell]));
        Assert.Contains(expected, h.Stdout.ToString());
        Assert.Contains("--execute", h.Stdout.ToString());
        Assert.True(IsAscii(h.Stdout.ToString()));
        Assert.DoesNotContain('\r', h.Stdout.ToString());
    }

    [Fact]
    public void 生成するキーは128文字の小文字の16進で毎回違う()
    {
        var keys = Enumerable.Range(0, 100).Select(_ => ApiKeyGenerator.Create()).ToList();
        Assert.All(keys, k => Assert.Matches(KeyPattern, k));
        Assert.Equal(100, keys.Distinct().Count());
    }

    // 本体の UserSettings の読み方（大文字小文字を区別しない、文字列の "true" も真、壊れた JSON は既定値）と同じ結果にする（#388）。
    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("{}", false)]
    [InlineData("{\"DisableApi\":true}", true)]
    [InlineData("{\"disableapi\":true}", true)]
    [InlineData("{\"DisableApi\":\"true\"}", true)]
    [InlineData("{\"DisableApi\":false}", false)]
    [InlineData("{\"DisableApi\":null}", false)]
    [InlineData("{broken", false)]
    [InlineData("[1]", false)]
    public void 利用者のAPI禁止を判定する(string? settings, bool expected)
    {
        var facts = new ApiAccessFacts(false, false, false, settings, null, false, null, null);
        Assert.Equal(expected ? ApiAccessVerdict.ApiDisabled : ApiAccessVerdict.Allowed, ApiAccessRule.Evaluate(facts, DateTime.UtcNow, TimeZoneInfo.Utc));
    }

    // テナントの DisableApi は利用者の AllowApi で上書きでき、利用者の DisableApi と契約は上書きできない（本体・McpServer と同じ）。
    [Theory]
    [InlineData(false, false, null, null, null, ApiAccessVerdict.Allowed)]
    [InlineData(true, false, null, null, null, ApiAccessVerdict.ApiDisabled)]
    [InlineData(true, true, null, null, null, ApiAccessVerdict.Allowed)]
    [InlineData(false, true, "{\"DisableApi\":true}", null, null, ApiAccessVerdict.ApiDisabled)]
    [InlineData(false, true, null, "{\"Api\":false}", null, ApiAccessVerdict.ContractApiDisabled)]
    [InlineData(false, true, null, null, "2026-11-30 11:59:59", ApiAccessVerdict.ContractExpired)]
    [InlineData(false, true, null, null, "2026-11-30 12:00:01", ApiAccessVerdict.Allowed)]
    [InlineData(false, false, null, null, "1899-12-31 00:00:00", ApiAccessVerdict.Allowed)]
    public void テナントと契約と利用者のAPI可否を本体と同じ順に判定する(bool tenantDisableApi, bool allowApi, string? userSettings,
        string? contractSettings, string? deadline, ApiAccessVerdict expected)
    {
        var facts = new ApiAccessFacts(false, false, allowApi, userSettings, null, tenantDisableApi, contractSettings,
            deadline is null ? null : DateTime.Parse(deadline, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(expected, ApiAccessRule.Evaluate(facts, CliHarness.Now, TimeZoneInfo.Utc));
    }

    [Fact]
    public void 契約の期限は利用者の時刻帯で比べる()
    {
        // 期限は時刻帯の現地時刻で、UTC の 12:00 は東京では 21:00。期限 20:00 は過ぎている。
        var tokyo = TimeZoneInfo.FindSystemTimeZoneById("Asia/Tokyo");
        var facts = new ApiAccessFacts(false, false, false, null, "Asia/Tokyo", false, null, new DateTime(2026, 11, 30, 20, 0, 0));
        Assert.Equal(ApiAccessVerdict.ContractExpired, ApiAccessRule.Evaluate(facts, CliHarness.Now, TimeZoneInfo.Utc));
        Assert.Equal(ApiAccessVerdict.Allowed, ApiAccessRule.Evaluate(facts with { UserTimeZone = null }, CliHarness.Now, TimeZoneInfo.Utc));
        Assert.Equal(ApiAccessVerdict.ContractExpired, ApiAccessRule.Evaluate(facts with { UserTimeZone = null }, CliHarness.Now, tokyo));
    }
}