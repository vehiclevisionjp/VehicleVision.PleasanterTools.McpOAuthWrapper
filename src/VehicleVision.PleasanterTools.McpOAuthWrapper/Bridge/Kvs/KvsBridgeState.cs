using StackExchange.Redis;
namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge.Kvs;

public sealed class KvsBridgeState(KvsBackend backend) : IBridgeState
{
    public async Task<bool> TryAttemptAsync(string id, CancellationToken ct, int limit = 5)
    {
        // 上限に達した要求は数えずに拒否する（SQLite 版と同じ）。拒否した分まで数えると、戻す相手がないので、
        // 正しい資格情報の同時接続が上限を超えただけで、失敗が 1 件もないのに締め出しが残る。
        const string script = "if tonumber(redis.call('GET',KEYS[1]) or '0')>=tonumber(ARGV[1]) then return 0 end; if redis.call('INCR',KEYS[1])==1 then redis.call('PEXPIRE',KEYS[1],900000) end; return 1";
        return (long)await backend.Database.ScriptEvaluateAsync(script, [backend.Key("attempt:" + id)], [limit]).WaitAsync(ct) == 1;
    }
    // 成功した試行の 1 回分だけを戻す。過去の失敗は残し、成功で制限を回避させない。
    public async Task ReleaseAsync(string id, CancellationToken ct)
    {
        const string script = "if redis.call('EXISTS',KEYS[1])==1 then if redis.call('DECR',KEYS[1])<=0 then redis.call('DEL',KEYS[1]) end end return 1";
        await backend.Database.ScriptEvaluateAsync(script, [backend.Key("attempt:" + id)]).WaitAsync(ct);
    }
    public async Task CreateConsentAsync(string id, CancellationToken ct, TimeSpan? lifetime = null)
    {
        if (!await backend.Database.StringSetAsync(backend.Key("consent:" + id), "1", lifetime ?? IBridgeState.DefaultConsentLifetime, When.NotExists).WaitAsync(ct))
        {
            throw new InvalidOperationException("同意の識別子が重複しました。");
        }
    }
    public async Task<bool> ConsumeConsentAsync(string id, CancellationToken ct) => !(await backend.Database.StringGetDeleteAsync(backend.Key("consent:" + id)).WaitAsync(ct)).IsNull;

    // TOTP の使用済み時間窓。窓の番号が記録より大きいときだけ進める（原子的）。15 分で失効する。
    public async Task<bool> TryAdvanceStepAsync(string id, long step, CancellationToken ct)
    {
        const string script = "local v=redis.call('GET',KEYS[1]); if v and tonumber(v)>=tonumber(ARGV[1]) then return 0 end; redis.call('SET',KEYS[1],ARGV[1],'PX',900000); return 1";
        return (long)await backend.Database.ScriptEvaluateAsync(script, [backend.Key("totp-step:" + id)], [step]).WaitAsync(ct) == 1;
    }
}
