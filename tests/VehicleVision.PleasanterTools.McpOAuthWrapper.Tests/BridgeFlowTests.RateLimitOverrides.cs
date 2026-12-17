using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge.Kvs;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 利用者・グループ・組織別の個別の上限（#258）の試験。
public sealed partial class BridgeFlowTests
{
    private static McpRateLimitOverrideEntry Entry(int[] ids, int? window = null, int? day = null, int? concurrency = null)
        => new() { Ids = [.. ids], PerUserPerWindow = window, PerUserPerDay = day, MaxConcurrentPerUser = concurrency };

    private static (McpRateLimiter Limiter, CountingGroupStore Groups) OverrideLimiter(McpRateLimitOptions limits,
        IReadOnlyCollection<int>? direct = null, IRateLimitStore? store = null, ILogger<McpRateLimiter>? logger = null, TimeProvider? clock = null)
    {
        var groups = new CountingGroupStore { Direct = direct ?? [] };
        var options = new BridgeOptions { McpRateLimit = limits, ConnectionAccess = { CacheSeconds = 30 } };
        clock ??= new ManualClock();
        var gate = new AccessGate(options, groups, clock);
        return (new McpRateLimiter(options, store ?? new MemoryRateLimitStore(clock), logger ?? NullLogger<McpRateLimiter>.Instance,
            clock, null, gate), groups);
    }

    private static async Task<int> CountAllowedAsync(McpRateLimiter limiter, PleasanterUser user, int attempts = 50)
    {
        var allowed = 0;
        for (var i = 0; i < attempts; i++)
        {
            using var lease = await limiter.AcquireAsync(user, default);
            if (lease.IsAcquired)
            {
                allowed++;
            }
        }

        return allowed;
    }

    [Fact]
    public async Task 個別の指定が無ければ全員が既定の上限になり所属も読まない()
    {
        var (limiter, groups) = OverrideLimiter(new McpRateLimitOptions { PerUserPerWindow = 3 });
        Assert.Equal(3, await CountAllowedAsync(limiter, Person(1, 10)));
        Assert.Equal(3, await CountAllowedAsync(limiter, Person(2)));
        Assert.Equal(0, groups.Calls);
    }

    [Fact]
    public async Task 利用者_グループ_組織_既定の順で細かい指定が勝つ()
    {
        var limits = new McpRateLimitOptions
        {
            PerUserPerWindow = 2,
            Overrides =
            {
                Users = [Entry([7], window: 5)],
                Groups = [Entry([20], window: 3)],
                Depts = [Entry([30], window: 4)]
            }
        };
        var (limiter, _) = OverrideLimiter(limits, direct: [20]);
        Assert.Equal(5, await CountAllowedAsync(limiter, Person(7, 30)));
        Assert.Equal(3, await CountAllowedAsync(limiter, Person(8, 30)));
        var (deptOnly, _) = OverrideLimiter(limits, direct: [99]);
        Assert.Equal(4, await CountAllowedAsync(deptOnly, Person(9, 30)));
        Assert.Equal(2, await CountAllowedAsync(deptOnly, Person(10, 31)));
        Assert.Equal(2, await CountAllowedAsync(deptOnly, Person(11)));
    }

    [Fact]
    public async Task 指定の無い項目は次の段へ進み指定のある項目だけ個別になる()
    {
        var limits = new McpRateLimitOptions
        {
            PerUserPerWindow = 2,
            MaxConcurrentPerUser = 1,
            Overrides = { Users = [Entry([7], concurrency: 3)], Depts = [Entry([30], window: 6)] }
        };
        var (limiter, _) = OverrideLimiter(limits);
        var user = Person(7, 30);
        var leases = new List<McpRateLimitLease>();
        for (var i = 0; i < 6; i++)
        {
            var lease = await limiter.AcquireAsync(user, default);
            Assert.True(lease.IsAcquired);
            leases.Add(lease);
            if (i == 2)
            {
                Assert.Equal("user-concurrency", (await limiter.AcquireAsync(user, default)).Kind);
                foreach (var held in leases)
                {
                    held.Dispose();
                }

                leases.Clear();
            }
        }
    }

    [Fact]
    public async Task 同じ段で複数に当てはまるときは項目ごとに厳しいほうで無制限は最も緩い()
    {
        var limits = new McpRateLimitOptions
        {
            PerUserPerWindow = 1,
            Overrides = { Groups = [Entry([20], window: 3), Entry([21], window: 6), Entry([22], window: 0), Entry([23], window: 0)] }
        };
        Assert.Equal(3, await CountAllowedAsync(OverrideLimiter(limits, direct: [20, 21]).Limiter, Person(1)));
        Assert.Equal(6, await CountAllowedAsync(OverrideLimiter(limits, direct: [21, 22]).Limiter, Person(1)));
        Assert.Equal(50, await CountAllowedAsync(OverrideLimiter(limits, direct: [22, 23]).Limiter, Person(1)));
    }

    [Fact]
    public async Task 無制限の指定は既定の上限を外し数えない()
    {
        var limits = new McpRateLimitOptions { PerUserPerWindow = 2, PerUserPerDay = 2, MaxConcurrentPerUser = 1, Overrides = { Users = [Entry([7], 0, 0, 0)] } };
        var (limiter, _) = OverrideLimiter(limits);
        var held = new List<McpRateLimitLease>();
        for (var i = 0; i < 20; i++)
        {
            var lease = await limiter.AcquireAsync(Person(7), default);
            Assert.True(lease.IsAcquired);
            held.Add(lease);
        }

        Assert.Equal(2, await CountAllowedAsync(limiter, Person(8)));
        var store = new RecordingRateLimitStore();
        var (recording, _) = OverrideLimiter(limits, store: store);
        using var one = await recording.AcquireAsync(Person(7), default);
        Assert.Empty(store.Keys);
    }

    [Fact]
    public async Task 既定が無制限でも個別の指定を受けた利用者だけが制限される()
    {
        var limits = new McpRateLimitOptions { Overrides = { Users = [Entry([7], window: 2)] } };
        var (limiter, _) = OverrideLimiter(limits);
        Assert.True(limiter.IsActive);
        Assert.Equal(2, await CountAllowedAsync(limiter, Person(7)));
        Assert.Equal(50, await CountAllowedAsync(limiter, Person(8)));
    }

    [Fact]
    public async Task 所属を読めないときは既定を使い利用者の指定は所属なしで決まる()
    {
        var limits = new McpRateLimitOptions
        {
            PerUserPerWindow = 2,
            Overrides = { Users = [Entry([7], window: 9)], Groups = [Entry([20], window: 30)], Depts = [Entry([30], window: 40)] }
        };
        var (limiter, groups) = OverrideLimiter(limits, direct: [20]);
        groups.Fail = true;
        Assert.Equal(2, await CountAllowedAsync(limiter, Person(8, 30)));
        Assert.Equal(9, await CountAllowedAsync(limiter, Person(7, 30)));
        // 利用者の指定が全項目を決めるなら、所属は読まない。
        var calls = groups.Calls;
        var full = new McpRateLimitOptions { Overrides = { Users = [Entry([7], 1, 1, 1)], Groups = [Entry([20], window: 30)] } };
        var (fullLimiter, fullGroups) = OverrideLimiter(full);
        fullGroups.Fail = true;
        Assert.Equal(1, await CountAllowedAsync(fullLimiter, Person(7)));
        Assert.Equal(0, fullGroups.Calls);
        Assert.True(calls > 0);
    }

    [Fact]
    public async Task 入れ子のグループの親にも指定が届く()
    {
        var groups = new CountingGroupStore { Direct = [21], Hierarchy = new GroupHierarchy([new GroupEdge(20, 21)], []) };
        var options = new BridgeOptions
        {
            McpRateLimit = { PerUserPerWindow = 1, Overrides = { Groups = [Entry([20], window: 4)] } },
            ConnectionAccess = { CacheSeconds = 30 }
        };
        var clock = new ManualClock();
        var limiter = new McpRateLimiter(options, new MemoryRateLimitStore(clock), NullLogger<McpRateLimiter>.Instance, clock, null, new AccessGate(options, groups, clock));
        Assert.Equal(4, await CountAllowedAsync(limiter, Person(1)));
    }

    [Fact]
    public async Task 所属は保持の間は読み直さず期限が切れたら反映する()
    {
        var limits = new McpRateLimitOptions { PerUserPerWindow = 1, Overrides = { Groups = [Entry([20], window: 5)] } };
        var clock = new ManualClock();
        var (limiter, groups) = OverrideLimiter(limits, direct: [20], clock: clock);
        Assert.Equal(5, await CountAllowedAsync(limiter, Person(1)));
        Assert.Equal(1, groups.DirectCalls);
        groups.Direct = [];
        clock.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(1, groups.DirectCalls);
        clock.Advance(TimeSpan.FromSeconds(60));
        Assert.Equal(1, await CountAllowedAsync(limiter, Person(1), 5));
        Assert.Equal(2, groups.DirectCalls);
    }

    [Fact]
    public async Task 拒否のログに適用した指定の段とIDが残る()
    {
        var logs = new CapturingLogs();
        using var factory = LoggerFactory.Create(builder => builder.AddProvider(logs));
        var limits = new McpRateLimitOptions
        {
            Overrides = { Users = [Entry([7], concurrency: 1)], Groups = [Entry([20, 21], window: 1)], Depts = [Entry([30], day: 1)] }
        };
        var (limiter, _) = OverrideLimiter(limits, direct: [20], logger: factory.CreateLogger<McpRateLimiter>());
        using var held = await limiter.AcquireAsync(Person(7), default);
        Assert.False((await limiter.AcquireAsync(Person(7), default)).IsAcquired);
        await CountAllowedAsync(limiter, Person(8), 3);
        Assert.Contains(logs.Messages, m => m.Contains("user-concurrency") && m.Contains("user:7"));
        Assert.Contains(logs.Messages, m => m.Contains("user-window") && m.Contains("group:20"));
        await CountAllowedAsync(limiter, Person(9, 30), 3);
        var (deptLimiter, _) = OverrideLimiter(limits, logger: factory.CreateLogger<McpRateLimiter>());
        await CountAllowedAsync(deptLimiter, Person(9, 30), 3);
        Assert.Contains(logs.Messages, m => m.Contains("user-day") && m.Contains("dept:30"));
    }

    [Fact]
    public async Task 管理画面の保存で個別の指定は消えない()
    {
        var root = Path.Combine(Path.GetTempPath(), "mcp-bridge-test-" + Guid.NewGuid().ToString("N"));
        var options = new BridgeOptions { McpRateLimit = { Overrides = { Users = [Entry([7], window: 2)] } } };
        var settings = new McpRateLimitSettings(options, Directory.CreateDirectory(root).FullName, null, NullLogger<McpRateLimitSettings>.Instance);
        try
        {
            Assert.True(await settings.SaveAsync(new McpRateLimitOptions { PerUserPerWindow = 5 }, default));
            Assert.Equal(5, settings.Current.Limits.PerUserPerWindow);
            Assert.Equal(2, settings.Current.Index.Resolve(settings.Current.Limits, 7, 0, new HashSet<int>()).Window.Value);
            await settings.StartAsync(default);
            Assert.Equal(2, settings.Current.Index.Resolve(settings.Current.Limits, 7, 0, new HashSet<int>()).Window.Value);
            await settings.StopAsync(default);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void 個別の指定の設定の誤りは起動前に拒否する()
    {
        static IConfiguration Config(params (string, string)[] values) => new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Item1, v.Item2))).Build();
        McpRateLimitConfigCheck.Validate(Config(("McpRateLimit:Overrides:Users:0:Ids:0", "7"), ("McpRateLimit:Overrides:Users:0:PerUserPerWindow", "0"),
            ("McpRateLimit:Overrides:Groups:0:Ids:0", "2"), ("McpRateLimit:Overrides:Groups:0:MaxConcurrentPerUser", "1")));
        foreach (var bad in new (string, string)[]
        {
            ("McpRateLimit:Overrides:Teams:0:Ids:0", "7"),
            ("McpRateLimit:Overrides:Users:0:GlobalPerWindow", "7"),
            ("McpRateLimit:Overrides:Users:0:PerUserPerWindow", "abc"),
            ("McpRateLimit:Overrides:Users:0:PerUserPerDay", "1.5"),
            ("McpRateLimit:Overrides:Users:0:PerUserPerDay:0", "1"),
            ("McpRateLimit:Overrides:Users:0:Ids:0", "x"),
            ("McpRateLimit:Overrides:Users:0:Ids:0", "0"),
            ("McpRateLimit:Overrides:Users:0:Ids", "7"),
            ("McpRateLimit:Overrides:Users:a", "7"),
            ("McpRateLimit:Overrides:Users", "7"),
            ("McpRateLimit:Overrides", "7")
        })
        {
            Assert.Throws<InvalidOperationException>(() => McpRateLimitConfigCheck.Validate(Config(bad)));
        }

        Assert.Empty(new McpRateLimitOptions { Overrides = { Users = [Entry([7], window: 0)], Depts = [Entry([7], day: 1)] } }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { Overrides = { Users = [Entry([7])] } }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { Overrides = { Users = [Entry([], window: 1)] } }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { Overrides = { Users = [Entry([7, 7], window: 1)] } }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { Overrides = { Groups = [Entry([7], window: 1), Entry([7], day: 1)] } }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { Overrides = { Users = [Entry([-1], window: 1)] } }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { Overrides = { Users = [Entry([7], window: -1)] } }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { Overrides = { Users = [Entry([7], window: McpRateLimitOptions.MaxCount + 1)] } }.Validate());
        Assert.NotEmpty(new McpRateLimitOptions { Overrides = { Users = [Entry([7], concurrency: McpRateLimitOptions.MaxConcurrent + 1)] } }.Validate());
    }

    [Fact]
    public void グループの指定は所属の保持が無いと起動を拒否する()
    {
        using var rejected = new BridgeFactory(configure: o => o.McpRateLimit.Overrides.Groups = [Entry([2], window: 5)]);
        var ex = Assert.ThrowsAny<Exception>(() => rejected.CreateClient());
        Assert.Contains("CacheSeconds", ex.ToString());
        using var accepted = new BridgeFactory(configure: o =>
        {
            o.McpRateLimit.Overrides.Groups = [Entry([2], window: 5)];
            o.ConnectionAccess.CacheSeconds = 30;
        });
        using var client = accepted.CreateClient();
    }

    [KvsFact]
    public async Task Kvsで計数を共有する複数台でも同じ個別の上限になる()
    {
        var prefix = "test-" + Guid.NewGuid().ToString("N");
        using var factory = new BridgeFactory(kvsPrefix: prefix);
        var backend = factory.Services.GetRequiredService<KvsBackend>();
        var id = 100000 + Random.Shared.Next(800000);
        McpRateLimitOptions Limits() => new() { WindowSeconds = 3600, PerUserPerWindow = 1, Overrides = { Users = [Entry([id], window: 4)] } };
        var (first, _) = OverrideLimiter(Limits(), store: new KvsRateLimitStore(backend), clock: TimeProvider.System);
        var (second, _) = OverrideLimiter(Limits(), store: new KvsRateLimitStore(backend), clock: TimeProvider.System);
        var overridden = Person(id);
        var total = await CountAllowedAsync(first, overridden, 3) + await CountAllowedAsync(second, overridden, 3);
        Assert.Equal(4, total);
        var other = Person(id + 1);
        Assert.Equal(1, await CountAllowedAsync(first, other, 3) + await CountAllowedAsync(second, other, 3));
    }
}
