using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Tests;

// 一括発行ツールとログイン中の自動発行が共有する発行の中核（#388）。結果の種類と証左の連鎖を McpServer と同じにする。
public sealed class IssueCoreTests : IDisposable
{
    private readonly string dir = Directory.CreateTempSubdirectory("issue-core-test-").FullName;
    private string LogPath => Path.Combine(dir, "evidence.jsonl");

    private sealed class ScriptedStore(KeyState first, int rows, KeyState after) : IApiKeyStore
    {
        private int probes;
        public int Updates { get; private set; }

        public Task<KeyState> ProbeAsync(int tenantId, int userId, CancellationToken cancellationToken)
            => Task.FromResult(probes++ == 0 ? first : after);

        public Task<bool> KeyExistsAsync(string apiKey, CancellationToken cancellationToken) => Task.FromResult(false);

        public Task<int> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken)
        {
            Updates++;
            return Task.FromResult(rows);
        }
    }

    private ApiKeyIssueCore Core(IApiKeyStore store, string? path = null)
        => new(store, new EvidenceLog(path ?? LogPath, CliHarness.HmacSecret), CliHarness.HmacSecret, "db.test:5432/pleasanter", "test/1");

    private static IssueRequest Request(bool dryRun = false) => new(1, 2, "admin_tool", "tester", dryRun);

    [Theory]
    [InlineData(KeyState.Empty, 1, KeyState.Present, IssueOutcome.Issued, 1)]
    [InlineData(KeyState.Present, 0, KeyState.Present, IssueOutcome.AlreadyIssued, 0)]
    [InlineData(KeyState.NotFound, 0, KeyState.NotFound, IssueOutcome.NotFound, 0)]
    [InlineData(KeyState.Empty, 0, KeyState.Empty, IssueOutcome.NotWritten, 1)]
    [InlineData(KeyState.Empty, 0, KeyState.Present, IssueOutcome.AlreadyIssued, 1)]
    [InlineData(KeyState.Empty, 0, KeyState.NotFound, IssueOutcome.NotFound, 1)]
    public async Task 結果の種類を書いた行数と読み直しで決める(KeyState first, int rows, KeyState after, IssueOutcome expected, int updates)
    {
        var store = new ScriptedStore(first, rows, after);
        var result = await Core(store).IssueAsync(Request());
        Assert.Equal(expected, result.Outcome);
        Assert.Equal(updates, store.Updates);
        Assert.Null(EvidenceLog.Verify(LogPath, CliHarness.HmacSecret));
        var lines = File.ReadAllLines(LogPath);
        Assert.Equal(updates == 1 ? 2 : 1, lines.Length);
        Assert.Contains($"\"outcome\":\"{expected}\"", lines[^1]);
    }

    [Fact]
    public async Task 予行は書かずに発行できるかだけを残す()
    {
        var store = new ScriptedStore(KeyState.Empty, 1, KeyState.Present);
        var result = await Core(store).IssueAsync(Request(dryRun: true));
        Assert.Equal(IssueOutcome.WouldIssue, result.Outcome);
        Assert.Equal(0, store.Updates);
        Assert.Contains("\"mode\":\"dry_run\"", File.ReadAllText(LogPath));
    }

    [Fact]
    public async Task 証左にattemptを書けなければDBへ書かない()
    {
        var store = new ScriptedStore(KeyState.Empty, 1, KeyState.Present);
        // ディレクトリはファイルとして開けない。
        var result = await Core(store, dir).IssueAsync(Request());
        Assert.Equal(IssueOutcome.EvidenceFailed, result.Outcome);
        Assert.Equal(0, store.Updates);
    }

    [Fact]
    public async Task 証左の書き換えと削除と別の秘密を検出する()
    {
        await Core(new ScriptedStore(KeyState.Empty, 1, KeyState.Present)).IssueAsync(Request());
        await Core(new ScriptedStore(KeyState.Empty, 1, KeyState.Present)).IssueAsync(Request() with { UserId = 3 });
        var lines = File.ReadAllLines(LogPath);
        Assert.Equal(4, lines.Length);
        Assert.Null(EvidenceLog.Verify(LogPath, CliHarness.HmacSecret));
        Assert.Equal(1, EvidenceLog.Verify(LogPath, new byte[16]));

        File.WriteAllLines(LogPath, [lines[0], lines[1].Replace("\"userId\":2", "\"userId\":9"), lines[2], lines[3]]);
        Assert.Equal(2, EvidenceLog.Verify(LogPath, CliHarness.HmacSecret));

        File.WriteAllLines(LogPath, [lines[0], lines[2], lines[3]]);
        Assert.Equal(2, EvidenceLog.Verify(LogPath, CliHarness.HmacSecret));
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(dir, true);
        }
        catch (IOException)
        {
        }
    }
}
