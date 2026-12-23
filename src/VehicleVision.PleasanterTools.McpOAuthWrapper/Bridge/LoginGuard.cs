using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using VehicleVision.PleasanterTools.Core.Security;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// 共通部品（Core.Security）の試行回数・使用済みの時間窓・使い捨ての印の保管先。SQLite（単体）と Redis（複数台）の実装はラッパーが持つ。
public sealed class SqliteBridgeState(IDbContextFactory<OAuthState> factory) : IBridgeState
{
    private readonly SemaphoreSlim _gate = new(1);

    // 行を残す期間の下限。使用済みの時間窓の記録も同じ表にあるため、試行の窓より短くしない。
    private static readonly TimeSpan Retention = TimeSpan.FromMinutes(15);

    // 失敗回数を OAuth 用 DB に保持し、再起動や IP の変更でも制限を維持する。上限に達した試行は数えない。
    public async ValueTask<bool> TryAcquireAsync(string key, int limit, TimeSpan window, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);

            var now = DateTime.UtcNow;
            var cutoff = now - (window > Retention ? window : Retention);
            await db.LoginAttempts.Where(x => x.WindowStart < cutoff).ExecuteDeleteAsync(cancellationToken);
            var attempt = await db.LoginAttempts.FindAsync([key], cancellationToken);
            if (attempt is null)
            {
                attempt = new LoginAttempt { Id = key, WindowStart = now };
                db.Add(attempt);
            }
            if (attempt.WindowStart + window <= now)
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

    // 成功した試行の 1 回分だけを戻す。過去の失敗は残し、成功で制限を回避させない。窓の終わりは変えない。
    public async ValueTask ReleaseAsync(string key, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);
            var attempt = await db.LoginAttempts.FindAsync([key], cancellationToken);
            if (attempt is null || attempt.Count <= 0)
            {
                return;
            }

            attempt.Count--;
            await db.SaveChangesAsync(cancellationToken);
        }
        finally { _gate.Release(); }
    }

    public async ValueTask<bool> TryCreateAsync(string id, TimeSpan lifetime, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);
            await db.PendingConsents.Where(x => x.ExpiresAt < DateTime.UtcNow).ExecuteDeleteAsync(cancellationToken);
            if (await db.PendingConsents.AnyAsync(x => x.Id == id, cancellationToken))
            {
                return false;
            }

            db.Add(new PendingConsent { Id = id, ExpiresAt = DateTime.UtcNow.Add(lifetime) });
            await db.SaveChangesAsync(cancellationToken);
            return true;
        }
        finally { _gate.Release(); }
    }

    public async ValueTask<bool> ConsumeAsync(string id, CancellationToken cancellationToken = default)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        return await db.PendingConsents.Where(x => x.Id == id && x.ExpiresAt > DateTime.UtcNow).ExecuteDeleteAsync(cancellationToken) == 1;
    }

    // TOTP の使用済み時間窓。既存の表（LoginAttempts）の Count に窓の番号だけを持つ（表を増やさず、既存の DB でも動く）。
    // 行は 15 分で掃除される。受け入れる窓は前後 90 秒以内なので、掃除後に古いコードが通ることはない（expires より長く残す）。
    public async ValueTask<bool> TryAdvanceAsync(string key, long timeStep, DateTimeOffset expires, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);
            var now = DateTime.UtcNow;
            var cutoff = now - Retention;
            await db.LoginAttempts.Where(x => x.WindowStart < cutoff).ExecuteDeleteAsync(cancellationToken);
            var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
            var row = await db.LoginAttempts.FindAsync([id], cancellationToken);
            if (row is not null && row.Count >= timeStep)
            {
                return false;
            }

            if (row is null)
            {
                db.Add(new LoginAttempt { Id = id, Count = checked((int)timeStep), WindowStart = now });
            }
            else
            {
                row.Count = checked((int)timeStep);
                row.WindowStart = now;
            }

            await db.SaveChangesAsync(cancellationToken);
            return true;
        }
        finally { _gate.Release(); }
    }
}

public interface IBridgeState : IAttemptStore, ITotpStepStore, IOneTimeStore
{
    /// <summary>印の既定の寿命。同意の票（数分）に合わせる。再生の防止など、より長く残す印は寿命を指定する。</summary>
    static readonly TimeSpan DefaultConsentLifetime = TimeSpan.FromMinutes(5);
}

public static class BridgeStateExtensions
{
    /// <summary>使い捨ての印を作る。<paramref name="lifetime"/> を省くと <see cref="IBridgeState.DefaultConsentLifetime"/>。重複する識別子は拒否する。</summary>
    public static async Task CreateConsentAsync(this IOneTimeStore store, string id, CancellationToken ct, TimeSpan? lifetime = null)
    {
        if (!await store.TryCreateAsync(id, lifetime ?? IBridgeState.DefaultConsentLifetime, ct))
        {
            throw new InvalidOperationException("同意の識別子が重複しました。");
        }
    }

    public static async Task<bool> ConsumeConsentAsync(this IOneTimeStore store, string id, CancellationToken ct) => await store.ConsumeAsync(id, ct);
}

// 試行制限の鍵と上限。AttemptGuard が鍵を SHA-256（16 進の大文字）にして保管先へ渡すため、以前の版が残した回数もそのまま数える。
internal static class LoginAttempts
{
    /// <summary>試行を数える窓。</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    // API キーモードの接続元ごとの上限。
    public static IReadOnlyList<AttemptRule> ApiKey(int tenantId, string attemptId) => [new($"{tenantId}:login:{attemptId.ToUpperInvariant()}", 5)];
}
