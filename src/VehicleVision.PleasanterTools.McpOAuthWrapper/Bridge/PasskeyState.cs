using Microsoft.EntityFrameworkCore;
using VehicleVision.PleasanterTools.Core.Passkey;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// SQLite モードのチャレンジと署名カウンターの保管先。oauth.db とは別の passkey.db にする
// （oauth.db は EnsureCreated で作るため、あとから表を足しても既存の DB には作られない）。パスキーログインが有効なときだけ作る。
public sealed class PasskeyState(DbContextOptions<PasskeyState> options) : DbContext(options)
{
    public DbSet<PasskeyChallenge> Challenges => Set<PasskeyChallenge>();
    public DbSet<PasskeyCounter> Counters => Set<PasskeyCounter>();
}

public sealed class PasskeyChallenge
{
    public string Id { get; set; } = "";
    public string Options { get; set; } = "";
    public DateTime ExpiresAt { get; set; }
}

public sealed class PasskeyCounter
{
    public string Id { get; set; } = "";
    public long SignCount { get; set; }
}

public sealed class SqlitePasskeyStore(IDbContextFactory<PasskeyState> factory) : IPleasanterPasskeyChallengeStore, IPleasanterPasskeyCounterStore
{
    private readonly SemaphoreSlim _gate = new(1);

    public async Task SaveAsync(string key, string optionsJson, DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);
            var now = DateTime.UtcNow;
            await db.Challenges.Where(x => x.ExpiresAt < now || x.Id == key).ExecuteDeleteAsync(cancellationToken);
            db.Add(new PasskeyChallenge { Id = key, Options = optionsJson, ExpiresAt = expiresAt.UtcDateTime });
            await db.SaveChangesAsync(cancellationToken);
        }
        finally { _gate.Release(); }
    }

    public async Task<string?> TakeAsync(string key, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);
            var challenge = await db.Challenges.AsNoTracking().FirstOrDefaultAsync(x => x.Id == key, cancellationToken);
            // 消せた 1 回だけを成功にする。
            if (challenge is null || await db.Challenges.Where(x => x.Id == key).ExecuteDeleteAsync(cancellationToken) != 1)
            {
                return null;
            }

            return challenge.ExpiresAt > DateTime.UtcNow ? challenge.Options : null;
        }
        finally { _gate.Release(); }
    }

    public async Task<bool> TryAdvanceAsync(string key, uint databaseCounter, uint signCount, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken);
            var row = await db.Counters.FindAsync([key], cancellationToken);
            var floor = Math.Max(databaseCounter, row?.SignCount ?? 0);
            if ((floor > 0 || signCount > 0) && signCount <= floor)
            {
                return false;
            }

            if (row is null)
            {
                db.Add(new PasskeyCounter { Id = key, SignCount = signCount });
            }
            else
            {
                row.SignCount = signCount;
            }

            await db.SaveChangesAsync(cancellationToken);
            return true;
        }
        finally { _gate.Release(); }
    }
}
