using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public sealed class SqliteBridgeState(IDbContextFactory<OAuthState> factory) : IBridgeState
{
    private readonly SemaphoreSlim _gate = new(1);

    // 失敗回数を OAuth 用 DB に保持し、再起動や IP の変更でも制限を維持する。
    public async Task<bool> TryAttemptAsync(string id, CancellationToken cancellationToken, int limit = 5)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);

            var now = DateTime.UtcNow;
            await db.LoginAttempts.Where(x => x.WindowStart < now.AddMinutes(-15)).ExecuteDeleteAsync(cancellationToken);
            var attempt = await db.LoginAttempts.FindAsync([id], cancellationToken);
            if (attempt is null)
            {
                attempt = new LoginAttempt { Id = id, WindowStart = now };
                db.Add(attempt);
            }
            if (attempt.WindowStart.AddMinutes(15) <= now)
            {
                attempt.WindowStart = now;
                attempt.Count = 0;
            }
            if (attempt.Count >= limit)
            {
                return false;
            }

            attempt.Count++;
            await db.SaveChangesAsync(cancellationToken);
            return true;
        }
        finally { _gate.Release(); }
    }

    // 成功した試行の 1 回分だけを戻す。過去の失敗は残し、成功で制限を回避させない。
    public async Task ReleaseAsync(string id, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);
            var attempt = await db.LoginAttempts.FindAsync([id], cancellationToken);
            if (attempt is null)
            {
                return;
            }

            if (attempt.Count > 1)
            {
                attempt.Count--;
            }
            else
            {
                db.Remove(attempt);
            }

            await db.SaveChangesAsync(cancellationToken);
        }
        finally { _gate.Release(); }
    }

    public async Task CreateConsentAsync(string id, CancellationToken ct, TimeSpan? lifetime = null)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        await db.PendingConsents.Where(x => x.ExpiresAt < DateTime.UtcNow).ExecuteDeleteAsync(ct);
        db.Add(new PendingConsent { Id = id, ExpiresAt = DateTime.UtcNow.Add(lifetime ?? IBridgeState.DefaultConsentLifetime) });
        await db.SaveChangesAsync(ct);
    }
    public async Task<bool> ConsumeConsentAsync(string id, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        return await db.PendingConsents.Where(x => x.Id == id && x.ExpiresAt > DateTime.UtcNow).ExecuteDeleteAsync(ct) == 1;
    }

    // TOTP の使用済み時間窓。既存の表（LoginAttempts）の Count に窓の番号だけを持つ（表を増やさず、既存の DB でも動く）。
    // 行は 15 分で掃除される。受け入れる窓は前後 90 秒以内なので、掃除後に古いコードが通ることはない。
    public async Task<bool> TryAdvanceStepAsync(string id, long step, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            await using var db = await factory.CreateDbContextAsync(ct);
            var now = DateTime.UtcNow;
            await db.LoginAttempts.Where(x => x.WindowStart < now.AddMinutes(-15)).ExecuteDeleteAsync(ct);
            var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id)));
            var row = await db.LoginAttempts.FindAsync([key], ct);
            if (row is not null && row.Count >= step)
            {
                return false;
            }

            if (row is null)
            {
                db.Add(new LoginAttempt { Id = key, Count = checked((int)step), WindowStart = now });
            }
            else
            {
                row.Count = checked((int)step);
                row.WindowStart = now;
            }

            await db.SaveChangesAsync(ct);
            return true;
        }
        finally { _gate.Release(); }
    }
}

public interface IBridgeState
{
    /// <summary>印の既定の寿命。同意の票（数分）に合わせる。再生の防止など、より長く残す印は寿命を指定する。</summary>
    static readonly TimeSpan DefaultConsentLifetime = TimeSpan.FromMinutes(5);

    Task<bool> TryAttemptAsync(string id, CancellationToken ct, int limit = 5);
    Task ReleaseAsync(string id, CancellationToken ct);
    /// <summary>使い捨ての印を作る。<paramref name="lifetime"/> を省くと <see cref="DefaultConsentLifetime"/>。重複する識別子は拒否する。</summary>
    Task CreateConsentAsync(string id, CancellationToken ct, TimeSpan? lifetime = null);
    Task<bool> ConsumeConsentAsync(string id, CancellationToken ct);
    // 窓の番号が、記録済みの最後の番号より大きいときだけ進めて true。同じ窓・古い窓（再利用）は false。
    Task<bool> TryAdvanceStepAsync(string id, long step, CancellationToken ct);
}

public sealed class LoginGuard(IBridgeState state)
{
    public Task<bool> TryAttemptAsync(int tenantId, string loginId, CancellationToken cancellationToken, int? userId = null) => state.TryAttemptAsync(Key(tenantId, loginId, userId), cancellationToken);
    public Task ReleaseAsync(int tenantId, string loginId, CancellationToken cancellationToken, int? userId = null) => state.ReleaseAsync(Key(tenantId, loginId, userId), cancellationToken);
    // ID／パスワードモード用。名前空間付きの鍵ごとに上限を指定する（MCP・API キーのログインとは別枠）。
    public Task<bool> TryAttemptKeyAsync(string key, int limit, CancellationToken cancellationToken) => state.TryAttemptAsync(KeyHash(key), cancellationToken, limit);
    public Task ReleaseKeyAsync(string key, CancellationToken cancellationToken) => state.ReleaseAsync(KeyHash(key), cancellationToken);
    private static string KeyHash(string key) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
    private static string Key(int tenantId, string loginId, int? userId) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{tenantId}:" + (userId.HasValue ? $"user:{userId.Value}" : $"login:{loginId.ToUpperInvariant()}"))));
}
