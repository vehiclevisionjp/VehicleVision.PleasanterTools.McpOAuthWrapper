using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// MCP 通信の流量制限（#250）の試験。窓・日・同時実行の部品は単体で、429 の形・許可拒否との順序・共通用のアカウントはラッパー全体で確かめる。
public sealed partial class BridgeFlowTests
{
    // 窓の計数は実時刻を窓の秒数で割った商で数える。実時間のままだと、要求の間で窓の境目をまたいだ回に計数が 1 に戻り、上限を超える要求が通ってしまう（#360）。
    // 流量制限だけ窓の途中で止めた時計を使い、許可拒否などほかの部品の時計は実時間のままにする。
    private static void PinRateLimitWindow(IServiceCollection services)
    {
        var clock = new ManualClock();
        Microsoft.Extensions.DependencyInjection.Extensions.ServiceCollectionDescriptorExtensions.RemoveAll<McpRateLimiter>(services);
        services.AddSingleton(provider => new McpRateLimiter(provider.GetRequiredService<BridgeOptions>(), provider.GetRequiredService<IRateLimitStore>(),
            provider.GetRequiredService<ILogger<McpRateLimiter>>(), clock, provider.GetRequiredService<McpRateLimitSettings>(), provider.GetRequiredService<AccessGate>()));
    }

    private static McpRateLimiter Limiter(McpRateLimitOptions limits, TimeProvider clock, IRateLimitStore? store = null, ILogger<McpRateLimiter>? logger = null)
        => new(new BridgeOptions { McpRateLimit = limits }, store ?? new MemoryRateLimitStore(clock), logger ?? NullLogger<McpRateLimiter>.Instance, clock);

    [Fact]
    public async Task 上限0や未設定は何も数えず従来どおり通す()
    {
        var store = new ThrowingRateLimitStore();
        var limiter = Limiter(new McpRateLimitOptions(), new ManualClock(), store);
        Assert.False(limiter.IsActive);
        for (var i = 0; i < 1000; i++)
        {
            Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        }

        Assert.Equal(0, store.Calls);
    }

    [Fact]
    public async Task 窓の上限を超えると拒否し窓が替われば通りRetryAfterは窓の残り秒数になる()
    {
        var clock = new ManualClock();
        var limiter = Limiter(new McpRateLimitOptions { PerUserPerWindow = 3 }, clock);
        for (var i = 0; i < 3; i++)
        {
            Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        }

        var denied = await limiter.AcquireAsync(1, 1, default);
        Assert.False(denied.IsAcquired);
        Assert.Equal("user-window", denied.Kind);
        Assert.Equal(60, denied.RetryAfterSeconds);
        // 別の利用者は別の枠。
        Assert.True((await limiter.AcquireAsync(1, 2, default)).IsAcquired);
        clock.Advance(TimeSpan.FromSeconds(45));
        Assert.Equal(15, (await limiter.AcquireAsync(1, 1, default)).RetryAfterSeconds);
        clock.Advance(TimeSpan.FromSeconds(15));
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
    }

    [Fact]
    public async Task 固定窓の境界では直前と直後で上限の2倍まで通る()
    {
        var clock = new ManualClock();
        clock.Advance(TimeSpan.FromSeconds(58));
        var limiter = Limiter(new McpRateLimitOptions { PerUserPerWindow = 2 }, clock);
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        Assert.False((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        clock.Advance(TimeSpan.FromSeconds(3));
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
    }

    [Fact]
    public async Task 日の上限は設定のタイムゾーンの日付で区切る()
    {
        // 2026-12-01 14:59:50 UTC は日本時間の 23:59:50。10 秒後に日本時間の日が替わる。
        var clock = new ManualClock();
        clock.Advance(TimeSpan.FromHours(14) + TimeSpan.FromMinutes(59) + TimeSpan.FromSeconds(50));
        var jst = Limiter(new McpRateLimitOptions { PerUserPerDay = 2, DayTimeZoneId = "Asia/Tokyo" }, clock);
        Assert.True((await jst.AcquireAsync(1, 1, default)).IsAcquired);
        Assert.True((await jst.AcquireAsync(1, 1, default)).IsAcquired);
        var denied = await jst.AcquireAsync(1, 1, default);
        Assert.Equal("user-day", denied.Kind);
        Assert.Equal(10, denied.RetryAfterSeconds);
        clock.Advance(TimeSpan.FromSeconds(11));
        Assert.True((await jst.AcquireAsync(1, 1, default)).IsAcquired);
        // 既定の UTC では同じ時刻でも日付は替わっていない（14:59:50 → 15:00:01 は同じ UTC の日）。
        var utcClock = new ManualClock();
        utcClock.Advance(TimeSpan.FromHours(14) + TimeSpan.FromMinutes(59) + TimeSpan.FromSeconds(50));
        var utc = Limiter(new McpRateLimitOptions { PerUserPerDay = 2 }, utcClock);
        await utc.AcquireAsync(1, 1, default);
        await utc.AcquireAsync(1, 1, default);
        utcClock.Advance(TimeSpan.FromSeconds(11));
        var utcDenied = await utc.AcquireAsync(1, 1, default);
        Assert.Equal("user-day", utcDenied.Kind);
        Assert.Equal(9 * 3600 - 1, utcDenied.RetryAfterSeconds);
    }

    [Fact]
    public async Task 同時実行は取得と解放を数え例外や二重の解放でも枠が戻る()
    {
        var limiter = Limiter(new McpRateLimitOptions { MaxConcurrentPerUser = 2, MaxConcurrentGlobal = 3 }, new ManualClock());
        var a1 = await limiter.AcquireAsync(1, 1, default);
        var a2 = await limiter.AcquireAsync(1, 1, default);
        Assert.Equal("user-concurrency", (await limiter.AcquireAsync(1, 1, default)).Kind);
        var b1 = await limiter.AcquireAsync(1, 2, default);
        Assert.Equal("global-concurrency", (await limiter.AcquireAsync(1, 3, default)).Kind);
        a1.Dispose();
        a1.Dispose();
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        a2.Dispose();
        b1.Dispose();
        // 保存先が例外を投げる窓の判定でも、同時実行の枠は戻る。
        var again = Limiter(new McpRateLimitOptions { MaxConcurrentPerUser = 1, PerUserPerWindow = 5 }, new ManualClock(), new CancellingRateLimitStore());
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => again.AcquireAsync(1, 1, cts.Token));
        using var held = await again.AcquireAsync(1, 1, default);
        Assert.True(held.IsAcquired);
    }

    [Fact]
    public async Task 窓で拒否された要求は同時実行の枠を持ち越さない()
    {
        var limiter = Limiter(new McpRateLimitOptions { PerUserPerWindow = 1, MaxConcurrentPerUser = 1 }, new ManualClock());
        using (await limiter.AcquireAsync(1, 1, default))
        {
        }

        Assert.Equal("user-window", (await limiter.AcquireAsync(1, 1, default)).Kind);
        Assert.Equal("user-window", (await limiter.AcquireAsync(1, 1, default)).Kind);
    }

    [Fact]
    public async Task 全体の窓は利用者をまたいで数える()
    {
        var limiter = Limiter(new McpRateLimitOptions { GlobalPerWindow = 3, PerUserPerWindow = 10 }, new ManualClock());
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        Assert.True((await limiter.AcquireAsync(1, 2, default)).IsAcquired);
        Assert.True((await limiter.AcquireAsync(1, 3, default)).IsAcquired);
        Assert.Equal("global-window", (await limiter.AcquireAsync(1, 4, default)).Kind);
    }

    [Fact]
    public async Task 保存先が使えないときは通し警告を記録し短時間は保存先を呼ばない()
    {
        var logs = new CapturingLogs();
        var clock = new ManualClock();
        var store = new ThrowingRateLimitStore();
        var limiter = Limiter(new McpRateLimitOptions { PerUserPerWindow = 1 }, clock, store, new LoggerFactory([logs]).CreateLogger<McpRateLimiter>());
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        Assert.True((await limiter.AcquireAsync(1, 1, default)).IsAcquired);
        Assert.Equal(1, store.Calls);
        var warning = Assert.Single(logs.Messages, m => m.Contains("流量制限の計数の保存先を使えない"));
        Assert.DoesNotContain("secret-connection", warning);
        clock.Advance(TimeSpan.FromSeconds(6));
        await limiter.AcquireAsync(1, 1, default);
        Assert.Equal(2, store.Calls);
    }

    [Fact]
    public async Task 計数のキーは数値のIDだけで秘密を含まない()
    {
        var store = new RecordingRateLimitStore();
        var limiter = Limiter(new McpRateLimitOptions { PerUserPerWindow = 5, PerUserPerDay = 5, GlobalPerWindow = 5 }, new ManualClock(), store);
        await limiter.AcquireAsync(1, 42, default);
        Assert.Equal(3, store.Keys.Count);
        Assert.All(store.Keys, k => Assert.Matches(@"^rl:1:[wd]:[ug]:(42:)?\d+$|^rl:1:w:g:\d+$", k));
    }

    [Fact]
    public void 設定の誤りは黙って捨てずに起動を拒否する()
    {
        static IConfiguration Config(params (string, string)[] values) => new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Item1, v.Item2))).Build();
        McpRateLimitConfigCheck.Validate(Config());
        McpRateLimitConfigCheck.Validate(Config(("McpRateLimit:PerUserPerWindow", "30"), ("McpRateLimit:DayTimeZoneId", "Asia/Tokyo")));
        Assert.Throws<InvalidOperationException>(() => McpRateLimitConfigCheck.Validate(Config(("McpRateLimit:PerUserPerWindwo", "30"))));
        Assert.Throws<InvalidOperationException>(() => McpRateLimitConfigCheck.Validate(Config(("McpRateLimit:PerUserPerWindow", "30 req"))));
        Assert.Throws<InvalidOperationException>(() => McpRateLimitConfigCheck.Validate(Config(("McpRateLimit:PerUserPerDay", "1.5"))));
        Assert.Throws<InvalidOperationException>(() => McpRateLimitConfigCheck.Validate(Config(("McpRateLimit:MaxConcurrentPerUser:0", "3"))));
        Assert.Throws<InvalidOperationException>(() => McpRateLimitConfigCheck.Validate(Config(("McpRateLimit", "100"))));
        var ex = Assert.Throws<InvalidOperationException>(() => McpRateLimitConfigCheck.Validate(Config(("McpRateLimit:PerUserPerDay", "secret-looking"))));
        Assert.DoesNotContain("secret-looking", ex.Message);
        Assert.NotEmpty(new McpRateLimitOptions { PerUserPerWindow = -1 }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { PerUserPerDay = McpRateLimitOptions.MaxCount + 1 }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { MaxConcurrentPerUser = McpRateLimitOptions.MaxConcurrent + 1 }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { WindowSeconds = 0 }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { DayTimeZoneId = "No/Such_Zone" }.Validate());
        Assert.Empty(new McpRateLimitOptions().Validate());
    }

    [Fact]
    public void 起動時の検証が不正な設定で失敗する()
    {
        using var factory = new BridgeFactory(configure: o => o.McpRateLimit.PerUserPerWindow = -5);
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        Assert.Contains("McpRateLimit", ex.ToString());
    }

    [Fact]
    public async Task 上限を超えると429とRetryAfterとJSONRPCの本文を返し上流へは送らない()
    {
        var logs = new CapturingLogs();
        using var factory = RulesFactory(_ => { }, logs: logs, more: o => o.McpRateLimit.PerUserPerWindow = 2, services: PinRateLimitWindow);
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
        var upstream = factory.Upstream.Keys.Count;
        using var denied = await browser.SendAsync(McpRequest(tokens.AccessToken));
        Assert.Equal(HttpStatusCode.TooManyRequests, denied.StatusCode);
        Assert.InRange(int.Parse(denied.Headers.GetValues("Retry-After").Single()), 1, 60);
        Assert.StartsWith("application/json", denied.Content.Headers.ContentType!.MediaType);
        var body = await denied.Content.ReadAsStringAsync();
        var json = JsonDocument.Parse(body).RootElement;
        Assert.Equal("2.0", json.GetProperty("jsonrpc").GetString());
        Assert.Equal(-32000, json.GetProperty("error").GetProperty("code").GetInt32());
        Assert.Contains("user-window", json.GetProperty("error").GetProperty("message").GetString());
        Assert.Equal(JsonValueKind.Null, json.GetProperty("id").ValueKind);
        Assert.DoesNotContain("original-key", body);
        Assert.Equal(upstream, factory.Upstream.Keys.Count);
        var all = string.Concat(logs.Messages.Where(m => m.Contains("流量制限")));
        Assert.Contains("UserId 1", all);
        Assert.Contains("user-window", all);
        Assert.DoesNotContain("alice", all);
        Assert.DoesNotContain("original-key", all);
        Assert.DoesNotContain(tokens.AccessToken, all);
    }

    [Fact]
    public async Task 許可拒否が先で拒否された利用者は流量の枠を使わない()
    {
        using var factory = RulesFactory(r => r.Deny.GroupIds = [200], more: o => o.McpRateLimit.PerUserPerWindow = 1, services: PinRateLimitWindow);
        factory.Sql("INSERT INTO Groups VALUES (1, 200, 0); INSERT INTO GroupMembers VALUES (200, 0, 1, 0);");
        using var browser = factory.Browser();
        // 接続時に拒否されるため、通信前に拒否の状態へ変える。
        factory.Sql("DELETE FROM GroupMembers WHERE GroupId = 200;");
        var tokens = await AuthorizeAsync(browser);
        factory.Sql("INSERT INTO GroupMembers VALUES (200, 0, 1, 0);");
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
        }

        factory.Sql("DELETE FROM GroupMembers WHERE GroupId = 200;");
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
    }

    [Fact]
    public async Task 共通用に作ったアカウントのキーで入ると数える枠はそのアカウント1つになる()
    {
        using var factory = new BridgeFactory(configure: o => o.McpRateLimit.PerUserPerWindow = 1, configureServices: PinRateLimitWindow);
        using var first = factory.Browser();
        using var second = factory.Browser();
        using var other = factory.Browser();
        var firstTokens = await AuthorizeAsync(first, loginId: "shared");
        var secondTokens = await AuthorizeAsync(second, loginId: "shared");
        var bobTokens = await AuthorizeAsync(other, loginId: "bob");
        Assert.Equal(HttpStatusCode.OK, (await first.SendAsync(McpRequest(firstTokens.AccessToken))).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await second.SendAsync(McpRequest(secondTokens.AccessToken))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await other.SendAsync(McpRequest(bobTokens.AccessToken))).StatusCode);
    }

    [Fact]
    public async Task 無効のときは何度でも通る()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        for (var i = 0; i < 20; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
        }
    }

    private sealed class ThrowingRateLimitStore : IRateLimitStore
    {
        public int Calls { get; private set; }

        public Task<long> IncrementAsync(string key, TimeSpan ttl, CancellationToken cancellationToken)
        {
            Calls++;
            throw new InvalidOperationException("secret-connection");
        }
    }

    private sealed class CancellingRateLimitStore : IRateLimitStore
    {
        public Task<long> IncrementAsync(string key, TimeSpan ttl, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(1L);
        }
    }

    private sealed class RecordingRateLimitStore : IRateLimitStore
    {
        public List<string> Keys { get; } = [];

        public Task<long> IncrementAsync(string key, TimeSpan ttl, CancellationToken cancellationToken)
        {
            Keys.Add(key);
            return Task.FromResult(1L);
        }
    }
}
