using System.Diagnostics.Metrics;
using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// MCP 通信の流量制限の設定（#250）。既定はすべて 0（無効）で、未設定なら今までと同じ。
/// 設定名は Pleasanter 本体の McpServer.RateLimit とは別の独自名にしてあり、混同しない（概念は揃える。FixedWindow の WindowSeconds・Concurrency の PermitLimit）。
/// </summary>
public sealed class McpRateLimitOptions
{
    public const int MaxCount = 10_000_000;
    public const int MaxConcurrent = 10_000;
    public const int MaxWindowSeconds = 3600;

    /// <summary>窓の長さ（秒）。固定窓。既定 60（= 1 分あたり）。</summary>
    [BindRequired]
    public int WindowSeconds { get; set; } = 60;

    /// <summary>利用者（ログインした本人の数値 UserId）ごとの、窓あたりのリクエスト数。0 は無制限。</summary>
    [BindRequired]
    public int PerUserPerWindow { get; set; }

    /// <summary>利用者ごとの 1 日あたりのリクエスト数。0 は無制限。日の区切りは DayTimeZoneId。</summary>
    [BindRequired]
    public int PerUserPerDay { get; set; }

    /// <summary>利用者ごとの同時実行数（SSE などの長い通信を含む）。インスタンスごとに数える。0 は無制限。</summary>
    [BindRequired]
    public int MaxConcurrentPerUser { get; set; }

    /// <summary>全体（テナントの全利用者）の、窓あたりのリクエスト数。KVS 利用時は全インスタンスで共有する。0 は無制限。</summary>
    [BindRequired]
    public int GlobalPerWindow { get; set; }

    /// <summary>全体の同時実行数。インスタンスごとに数える。0 は無制限。</summary>
    [BindRequired]
    public int MaxConcurrentGlobal { get; set; }

    /// <summary>1 日の区切りのタイムゾーン（既定 UTC。日本時間なら Asia/Tokyo）。</summary>
    [BindRequired]
    public string DayTimeZoneId { get; set; } = "UTC";

    /// <summary>利用者・グループ・組織別の個別の上限（#258）。設定ファイルだけで指定する（管理画面では編集せず、保存しても消えない）。既定は空で、全員が上の既定値になる。</summary>
    [BindNever]
    public McpRateLimitOverrides Overrides { get; set; } = new();

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsActive => PerUserPerWindow > 0 || PerUserPerDay > 0 || MaxConcurrentPerUser > 0 || GlobalPerWindow > 0 || MaxConcurrentGlobal > 0
        || !Overrides.IsEmpty;

    public IReadOnlyList<string> Validate()
    {
        var problems = new List<string>();
        Overrides.Validate(problems);
        Check(problems, nameof(PerUserPerWindow), PerUserPerWindow, MaxCount);
        Check(problems, nameof(PerUserPerDay), PerUserPerDay, MaxCount);
        Check(problems, nameof(GlobalPerWindow), GlobalPerWindow, MaxCount);
        Check(problems, nameof(MaxConcurrentPerUser), MaxConcurrentPerUser, MaxConcurrent);
        Check(problems, nameof(MaxConcurrentGlobal), MaxConcurrentGlobal, MaxConcurrent);
        if (WindowSeconds is < 1 or > MaxWindowSeconds)
        {
            problems.Add($"McpRateLimit:WindowSeconds は 1～{MaxWindowSeconds} で指定してください。");
        }

        try
        {
            _ = TimeZoneInfo.FindSystemTimeZoneById(DayTimeZoneId);
        }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException or ArgumentException)
        {
            problems.Add("McpRateLimit:DayTimeZoneId のタイムゾーンが見つかりません（Linux のコンテナでは tzdata が必要です）。");
        }

        return problems;
    }

    private static void Check(List<string> problems, string name, int value, int max)
    {
        if (value < 0 || value > max)
        {
            problems.Add($"McpRateLimit:{name} は 0（無制限）～{max} で指定してください。");
        }
    }
}

/// <summary>
/// McpRateLimit の設定の生の値の検査。綴りの違う項目や数値でない値を黙って捨てると、制限が無効になる方向へ倒れるため、起動時に厳密に確かめる。
/// 値そのものはメッセージに含めない。なお JSON の文字列 "100" は、設定の仕組み上、数値の 100 と区別できず受け付ける。
/// </summary>
public static class McpRateLimitConfigCheck
{
    private static readonly string[] Keys =
    [
        "WindowSeconds", "PerUserPerWindow", "PerUserPerDay", "MaxConcurrentPerUser", "GlobalPerWindow", "MaxConcurrentGlobal", "DayTimeZoneId", "Overrides"
    ];

    public static void Validate(Microsoft.Extensions.Configuration.IConfiguration general)
    {
        var section = general.GetSection("McpRateLimit");
        var problems = new List<string>();
        if (section.Value is { Length: > 0 })
        {
            problems.Add("McpRateLimit はオブジェクトで指定してください。");
        }

        foreach (var child in section.GetChildren())
        {
            if (!Keys.Contains(child.Key, StringComparer.OrdinalIgnoreCase))
            {
                problems.Add($"McpRateLimit:{child.Key} は未知の項目です。");
            }
            else if (child.Key.Equals("Overrides", StringComparison.OrdinalIgnoreCase))
            {
                McpRateLimitOverridesConfigCheck.Validate(child, problems);
            }
            else if (child.GetChildren().Any())
            {
                problems.Add($"McpRateLimit:{child.Key} は単一の値で指定してください。");
            }
            else if (!child.Key.Equals("DayTimeZoneId", StringComparison.OrdinalIgnoreCase)
                && !int.TryParse(child.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
            {
                problems.Add($"McpRateLimit:{child.Key} が整数ではありません。");
            }
        }

        if (problems.Count > 0)
        {
            throw new InvalidOperationException("McpRateLimit の設定が不正です（黙って無視すると制限が効かなくなるため起動しません）: " + string.Join(" ", problems));
        }
    }
}

/// <summary>流量制限の計数の保存先。固定窓のカウンターを原子的に 1 増やして返す。キーには数値の UserId だけを含め、API キー・トークン・ログイン ID は含めない。</summary>
public interface IRateLimitStore
{
    Task<long> IncrementAsync(string key, TimeSpan ttl, CancellationToken cancellationToken);
}

/// <summary>単一インスタンス用。再起動で消える。複数台では共有されない（KVS を使う）。</summary>
public sealed class MemoryRateLimitStore(TimeProvider? clock = null) : IRateLimitStore
{
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly Dictionary<string, (long Count, DateTimeOffset Expires)> counters = [];
    private readonly object gate = new();
    private DateTimeOffset nextSweep = DateTimeOffset.MinValue;

    public int Count
    {
        get
        {
            lock (gate)
            {
                return counters.Count;
            }
        }
    }

    public Task<long> IncrementAsync(string key, TimeSpan ttl, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();
        lock (gate)
        {
            if (now >= nextSweep)
            {
                foreach (var expired in counters.Where(x => x.Value.Expires <= now).Select(x => x.Key).ToList())
                {
                    counters.Remove(expired);
                }

                nextSweep = now.AddSeconds(30);
            }

            var live = counters.TryGetValue(key, out var current) && current.Expires > now;
            var count = live ? current.Count + 1 : 1;
            counters[key] = (count, live ? current.Expires : now + ttl);
            return Task.FromResult(count);
        }
    }
}

/// <summary>流量制限の判定結果。Dispose で同時実行の枠を返す（例外・キャンセル・SSE の終了でも、using で必ず返す）。</summary>
public sealed class McpRateLimitLease : IDisposable
{
    public static McpRateLimitLease None { get; } = new(null, "", 0);

    private Action? release;

    internal McpRateLimitLease(Action? release, string kind, int retryAfterSeconds)
    {
        this.release = release;
        Kind = kind;
        RetryAfterSeconds = retryAfterSeconds;
    }

    public bool IsAcquired => Kind.Length == 0;

    /// <summary>超過した上限の種類（user-window・user-day・user-concurrency・global-window・global-concurrency）。許可のときは空。</summary>
    public string Kind { get; }

    public int RetryAfterSeconds { get; }

    public void Dispose() => Interlocked.Exchange(ref release, null)?.Invoke();
}

/// <summary>
/// MCP 通信の流量制限（#250）。判定の順は、同時実行（利用者→全体）→ 窓（利用者）→ 日（利用者）→ 窓（全体）。
/// 拒否した段階より後ろは数えない。窓・日は固定窓（境界をまたぐと最大で上限の 2 倍の突発が通る）。
/// 計数の保存先が使えないときは通す（フェイルオープン。警告を記録し、短時間は保存先を呼ばない）。同時実行はこのインスタンスの中だけで数える。
/// </summary>
public sealed class McpRateLimiter
{
    private static readonly Meter Meter = new("VehicleVision.PleasanterTools.McpOAuthWrapper");
    private static readonly Counter<long> Rejected = Meter.CreateCounter<long>("mcp.ratelimit.rejected");
    private static readonly Counter<long> StoreFailures = Meter.CreateCounter<long>("mcp.ratelimit.store_failures");
    private static readonly TimeSpan BreakerSpan = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan LogInterval = TimeSpan.FromMinutes(1);
    private const int MaxLogKeys = 10000;

    private readonly McpRateLimitPolicy defaultPolicy;
    private readonly McpRateLimitSettings? settings;
    private readonly AccessGate? memberships;
    private readonly IRateLimitStore store;
    private readonly ILogger<McpRateLimiter> logger;
    private readonly TimeProvider time;
    private readonly object gate = new();
    private readonly Dictionary<int, int> perUser = [];
    private readonly Dictionary<string, DateTimeOffset> lastLogged = [];
    private int global;
    private long breakerUntilTicks;
    private long rejectedCount;
    private long storeFailureCount;
    private long authenticatedRequests;
    private long requestBytes;
    private long responseBytes;
    private long unmeasuredRequests;
    private long unmeasuredResponses;

    public McpRateLimiter(BridgeOptions options, IRateLimitStore store, ILogger<McpRateLimiter> logger, TimeProvider? clock = null)
        : this(options, store, logger, clock, null) { }

    internal McpRateLimiter(BridgeOptions options, IRateLimitStore store, ILogger<McpRateLimiter> logger,
        TimeProvider? clock, McpRateLimitSettings? settings, AccessGate? memberships = null)
    {
        defaultPolicy = new McpRateLimitPolicy(options.McpRateLimit);
        this.settings = settings;
        this.memberships = memberships;
        this.store = store;
        this.logger = logger;
        time = clock ?? TimeProvider.System;
        Meter.CreateObservableGauge("mcp.ratelimit.in_flight", () => Volatile.Read(ref global),
            description: "このインスタンスで処理中の MCP 通信の数");
    }

    public bool IsActive => Policy.Limits.IsActive;

    /// <summary>個別の上限が利用者の組織（Users.DeptId）の読み取りを要するか（既存の利用者の読み取りへ列を足すだけで、問い合わせは増えない）。</summary>
    internal bool NeedsDeptColumn => defaultPolicy.Limits.Overrides.UsesDepts;

    private McpRateLimitPolicy Policy => settings?.Current ?? defaultPolicy;

    internal McpTrafficSnapshot GetSnapshot() => new(Policy.Limits, Volatile.Read(ref global),
        Interlocked.Read(ref rejectedCount), Interlocked.Read(ref storeFailureCount),
        Volatile.Read(ref breakerUntilTicks) > time.GetUtcNow().UtcTicks, store is Kvs.KvsRateLimitStore,
        Interlocked.Read(ref authenticatedRequests), Interlocked.Read(ref requestBytes) / 4,
        Interlocked.Read(ref responseBytes) / 4, Interlocked.Read(ref unmeasuredRequests), Interlocked.Read(ref unmeasuredResponses));

    internal void RecordAuthenticatedRequest() => Interlocked.Increment(ref authenticatedRequests);

    internal void RecordPayload(long? requestSize, long? responseSize)
    {
        if (requestSize is { } input)
        {
            Interlocked.Add(ref requestBytes, input);
        }
        else
        {
            Interlocked.Increment(ref unmeasuredRequests);
        }
        if (responseSize is { } output)
        {
            Interlocked.Add(ref responseBytes, output);
        }
        else
        {
            Interlocked.Increment(ref unmeasuredResponses);
        }
    }

    public Task<McpRateLimitLease> AcquireAsync(int tenantId, int userId, CancellationToken cancellationToken)
    {
        var policy = Policy;
        return AcquireAsync(policy, tenantId, userId, policy.Defaults, cancellationToken);
    }

    /// <summary>個別の上限（利用者・グループ・組織）を適用して判定する。計数のキーは利用者ごとのままで、変わるのは適用する上限だけ。</summary>
    public async Task<McpRateLimitLease> AcquireAsync(PleasanterUser user, CancellationToken cancellationToken)
    {
        var policy = Policy;
        var effective = policy.Index == McpRateLimitOverrideIndex.Empty
            ? policy.Defaults
            : await ResolveAsync(policy, user, cancellationToken);
        return await AcquireAsync(policy, user.TenantId, user.UserId, effective, cancellationToken);
    }

    private async Task<EffectiveUserLimits> ResolveAsync(McpRateLimitPolicy policy, PleasanterUser user, CancellationToken cancellationToken)
    {
        IReadOnlySet<int>? groupIds = null;
        if (policy.Index.NeedsGroups(user.UserId))
        {
            var failed = false;
            try
            {
                // 所属は許可・拒否の判定と同じ読み取り・保持（CacheSeconds）を使う。新しい問い合わせの経路は作らない。
                groupIds = memberships is null ? null : await memberships.ReadExpandedGroupsAsync(user, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                failed = true;
                if (ShouldLog("membership", 0, time.GetUtcNow()))
                {
                    logger.LogWarning("グループの所属を読めないため、個別の上限のうちグループ・組織の指定を使わず既定の上限を適用します（例外 {Type}）。", ex.GetType().Name);
                }
            }

            if (groupIds is null && !failed && ShouldLog("membership-unknown", 0, time.GetUtcNow()))
            {
                logger.LogWarning("グループの所属を確定できないため、個別の上限のうちグループ・組織の指定を使わず既定の上限を適用します。");
            }
        }
        else
        {
            groupIds = new HashSet<int>();
        }

        return policy.Index.Resolve(policy.Limits, user.UserId, user.DeptId, groupIds);
    }

    private async Task<McpRateLimitLease> AcquireAsync(McpRateLimitPolicy policy, int tenantId, int userId,
        EffectiveUserLimits effective, CancellationToken cancellationToken)
    {
        var limits = policy.Limits;
        if (TryEnter(userId, limits, effective.Concurrency.Value) is { } kind)
        {
            return Reject(kind, 5, userId, effective.Concurrency.Source);
        }

        var lease = new McpRateLimitLease(() => Leave(userId), "", 0);
        var now = time.GetUtcNow();
        try
        {
            if ((effective.Window.Value > 0 || effective.Day.Value > 0 || limits.GlobalPerWindow > 0)
                && Volatile.Read(ref breakerUntilTicks) <= now.UtcTicks
                && await CheckWindowsAsync(policy, effective, tenantId, userId, now, cancellationToken) is { } rejected)
            {
                lease.Dispose();
                return Reject(rejected.Kind, rejected.RetryAfter, userId, rejected.Source);
            }
        }
        catch
        {
            lease.Dispose();
            throw;
        }

        return lease;
    }

    private async Task<(string Kind, int RetryAfter, string Source)?> CheckWindowsAsync(McpRateLimitPolicy policy,
        EffectiveUserLimits effective, int tenantId, int userId, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var limits = policy.Limits;
        try
        {
            var window = Math.DivRem(now.ToUnixTimeSeconds(), limits.WindowSeconds, out var elapsed);
            var windowRetry = (int)Math.Max(1, limits.WindowSeconds - elapsed);
            var windowTtl = TimeSpan.FromSeconds(limits.WindowSeconds + 5);
            if (effective.Window.Value > 0
                && await store.IncrementAsync($"rl:{tenantId}:w:u:{userId}:{window}", windowTtl, cancellationToken) > effective.Window.Value)
            {
                return ("user-window", windowRetry, effective.Window.Source);
            }

            if (effective.Day.Value > 0)
            {
                var (day, retry) = DayBucket(now, policy.Zone);
                if (await store.IncrementAsync($"rl:{tenantId}:d:u:{userId}:{day}", TimeSpan.FromSeconds(retry + 3600), cancellationToken) > effective.Day.Value)
                {
                    return ("user-day", retry, effective.Day.Source);
                }
            }

            if (limits.GlobalPerWindow > 0
                && await store.IncrementAsync($"rl:{tenantId}:w:g:{window}", windowTtl, cancellationToken) > limits.GlobalPerWindow)
            {
                return ("global-window", windowRetry, EffectiveUserLimits.DefaultSource);
            }

            return null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // 計数の保存先の障害で MCP を止めない。種類名だけを記録する（接続文字列などを含みうるメッセージは出さない）。
            Interlocked.Exchange(ref breakerUntilTicks, (now + BreakerSpan).UtcTicks);
            Interlocked.Increment(ref storeFailureCount);
            StoreFailures.Add(1);
            if (ShouldLog("store", 0, now))
            {
                logger.LogWarning("流量制限の計数の保存先を使えないため、制限をかけずに通します（{Seconds} 秒間は保存先を呼びません。例外 {Type}）。",
                    BreakerSpan.TotalSeconds, ex.GetType().Name);
            }

            return null;
        }
    }

    // 日の区切りは設定のタイムゾーン。キーに使う日付と、次の区切りまでの秒数を返す。
    private static (string Day, int RetrySeconds) DayBucket(DateTimeOffset now, TimeZoneInfo zone)
    {
        var local = TimeZoneInfo.ConvertTime(now, zone);
        var nextLocal = local.Date.AddDays(1);
        DateTimeOffset next;
        try
        {
            next = new DateTimeOffset(nextLocal, zone.GetUtcOffset(nextLocal));
        }
        catch (ArgumentException)
        {
            next = now.AddHours(24);
        }

        var retry = (int)Math.Clamp(Math.Ceiling((next - now).TotalSeconds), 1, 90000);
        return (local.ToString("yyyyMMdd", CultureInfo.InvariantCulture), retry);
    }

    private string? TryEnter(int userId, McpRateLimitOptions limits, int perUserConcurrency)
    {
        lock (gate)
        {
            perUser.TryGetValue(userId, out var mine);
            if (perUserConcurrency > 0 && mine >= perUserConcurrency)
            {
                return "user-concurrency";
            }

            if (limits.MaxConcurrentGlobal > 0 && global >= limits.MaxConcurrentGlobal)
            {
                return "global-concurrency";
            }

            perUser[userId] = mine + 1;
            global++;
            return null;
        }
    }

    private void Leave(int userId)
    {
        lock (gate)
        {
            if (perUser.TryGetValue(userId, out var mine))
            {
                if (mine <= 1)
                {
                    perUser.Remove(userId);
                }
                else
                {
                    perUser[userId] = mine - 1;
                }
            }

            global--;
        }
    }

    private McpRateLimitLease Reject(string kind, int retryAfter, int userId, string source)
    {
        Interlocked.Increment(ref rejectedCount);
        Rejected.Add(1, new KeyValuePair<string, object?>("kind", kind));
        if (ShouldLog(kind, userId, time.GetUtcNow()))
        {
            logger.LogWarning("MCP 通信が流量制限を超えたため拒否しました（種類 {Kind}、UserId {UserId}、適用した指定 {Source}）。同じ種類・利用者の拒否は 1 分に 1 回だけ記録します。", kind, userId, source);
        }

        return new McpRateLimitLease(null, kind, retryAfter);
    }

    private bool ShouldLog(string kind, int userId, DateTimeOffset now)
    {
        var key = $"{kind}:{userId}";
        lock (lastLogged)
        {
            if (lastLogged.TryGetValue(key, out var last) && now - last < LogInterval)
            {
                return false;
            }

            if (lastLogged.Count >= MaxLogKeys)
            {
                lastLogged.Clear();
            }

            lastLogged[key] = now;
            return true;
        }
    }

    /// <summary>429 と Retry-After。本文は Pleasanter 本体の MCP と同じ形（JSON-RPC のエラー、id は null）で、どの上限かだけを伝える。他人の情報は出さない。</summary>
    public static async Task WriteRejectedAsync(HttpContext context, McpRateLimitLease lease)
    {
        if (context.Response.HasStarted)
        {
            return;
        }

        context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        context.Response.Headers.RetryAfter = lease.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        context.Response.ContentType = "application/json";
        var body = new
        {
            jsonrpc = "2.0",
            error = new { code = -32000, message = $"Rate limit exceeded ({lease.Kind}). Retry after {lease.RetryAfterSeconds} seconds." },
            id = (string?)null
        };
        await context.Response.WriteAsync(JsonSerializer.Serialize(body), context.RequestAborted);
    }
}

internal sealed record McpTrafficSnapshot(McpRateLimitOptions Limits, int InFlight, long Rejected, long StoreFailures,
    bool BypassingWindowLimits, bool SharedCounters, long AuthenticatedRequests, long ApproximateRequestTokens,
    long ApproximateResponseTokens, long UnmeasuredRequests, long UnmeasuredResponses);
