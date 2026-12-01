using StackExchange.Redis;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge.Kvs;

/// <summary>複数台用。KVS（Redis／Valkey）の固定窓カウンター。キーは数値の UserId だけを含み、期限で自動的に消える。</summary>
public sealed class KvsRateLimitStore(KvsBackend backend) : IRateLimitStore
{
    private const string Script = "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('PEXPIRE',KEYS[1],ARGV[1]) end; return n";

    public async Task<long> IncrementAsync(string key, TimeSpan ttl, CancellationToken cancellationToken)
        => (long)await backend.Database.ScriptEvaluateAsync(Script, [backend.Key(key)], [(long)ttl.TotalMilliseconds]).WaitAsync(cancellationToken);
}
