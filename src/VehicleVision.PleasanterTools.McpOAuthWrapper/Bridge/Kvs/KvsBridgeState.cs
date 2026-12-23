using StackExchange.Redis;
namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge.Kvs;

public sealed class KvsBridgeState(KvsBackend backend) : IBridgeState
{
    // 上限に達した試行は数えない。窓の終わりは最初の試行で決まり、戻しても変わらない。
    public async ValueTask<bool> TryAcquireAsync(string key, int limit, TimeSpan window, CancellationToken cancellationToken = default)
    {
        // 拒否した分まで数えると、戻す相手がないので、正しい資格情報の同時接続が上限を超えただけで締め出しが残る（#428）。
        const string script = "local n=tonumber(redis.call('GET',KEYS[1]) or '0'); if n>=tonumber(ARGV[1]) then return 0 end; redis.call('INCR',KEYS[1]); if redis.call('PTTL',KEYS[1])<0 then redis.call('PEXPIRE',KEYS[1],ARGV[2]) end; return 1";
        return (long)await backend.Database.ScriptEvaluateAsync(script, [backend.Key("attempt:" + key)], [limit, (long)window.TotalMilliseconds]).WaitAsync(cancellationToken) == 1;
    }
    // 成功した試行の 1 回分だけを戻す。過去の失敗は残し、成功で制限を回避させない。
    public async ValueTask ReleaseAsync(string key, CancellationToken cancellationToken = default)
    {
        const string script = "if tonumber(redis.call('GET',KEYS[1]) or '0')>0 then redis.call('DECR',KEYS[1]) end return 1";
        await backend.Database.ScriptEvaluateAsync(script, [backend.Key("attempt:" + key)]).WaitAsync(cancellationToken);
    }
    public async ValueTask<bool> TryCreateAsync(string id, TimeSpan lifetime, CancellationToken cancellationToken = default)
        => await backend.Database.StringSetAsync(backend.Key("consent:" + id), "1", lifetime, When.NotExists).WaitAsync(cancellationToken);
    public async ValueTask<bool> ConsumeAsync(string id, CancellationToken cancellationToken = default)
        => !(await backend.Database.StringGetDeleteAsync(backend.Key("consent:" + id)).WaitAsync(cancellationToken)).IsNull;

    // TOTP の使用済み時間窓。窓の番号が記録より大きいときだけ進める（原子的）。15 分で失効する（expires より長く残す）。
    public async ValueTask<bool> TryAdvanceAsync(string key, long timeStep, DateTimeOffset expires, CancellationToken cancellationToken = default)
    {
        const string script = "local v=redis.call('GET',KEYS[1]); if v and tonumber(v)>=tonumber(ARGV[1]) then return 0 end; redis.call('SET',KEYS[1],ARGV[1],'PX',900000); return 1";
        return (long)await backend.Database.ScriptEvaluateAsync(script, [backend.Key("totp-step:" + key)], [timeStep]).WaitAsync(cancellationToken) == 1;
    }
}
