using StackExchange.Redis;
using VehicleVision.PleasanterTools.Core.Passkey;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge.Kvs;

// Redis モードのチャレンジと署名カウンターの保管先。カウンターは期限を付けずに残す（KVS の永続化が前提）。
public sealed class KvsPasskeyStore(KvsBackend backend) : IPleasanterPasskeyChallengeStore, IPleasanterPasskeyCounterStore
{
    public async Task SaveAsync(string key, string optionsJson, DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        var lifetime = expiresAt - DateTimeOffset.UtcNow;
        if (lifetime > TimeSpan.Zero)
        {
            await backend.Database.StringSetAsync(backend.Key("passkey-challenge:" + key), optionsJson, lifetime).WaitAsync(cancellationToken);
        }
    }

    public async Task<string?> TakeAsync(string key, CancellationToken cancellationToken)
    {
        var value = await backend.Database.StringGetDeleteAsync(backend.Key("passkey-challenge:" + key)).WaitAsync(cancellationToken);
        return value.IsNull ? null : value.ToString();
    }

    public async Task<bool> TryAdvanceAsync(string key, uint databaseCounter, uint signCount, CancellationToken cancellationToken)
    {
        const string script = "local f=tonumber(redis.call('GET',KEYS[1]) or '0'); local d=tonumber(ARGV[1]); if d>f then f=d end; "
            + "local c=tonumber(ARGV[2]); if (f>0 or c>0) and c<=f then return 0 end; redis.call('SET',KEYS[1],ARGV[2]); return 1";
        return (long)await backend.Database.ScriptEvaluateAsync(script, [backend.Key("passkey-counter:" + key)],
            [(long)databaseCounter, (long)signCount]).WaitAsync(cancellationToken) == 1;
    }
}
