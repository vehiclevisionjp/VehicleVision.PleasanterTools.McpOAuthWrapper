using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// TOTP の計算と検証部（#298）の単体試験。RFC 6238 付録 B の試験ベクトルを使う。実機（Pleasanter 本体の画面・DB）では未確認。
public sealed class TotpTests
{
    private static readonly byte[] Sha1Key = Encoding.ASCII.GetBytes("12345678901234567890");
    private static readonly byte[] Sha256Key = Encoding.ASCII.GetBytes("12345678901234567890123456789012");
    private static readonly byte[] Sha512Key = Encoding.ASCII.GetBytes("1234567890123456789012345678901234567890123456789012345678901234");
    // Sha1Key の Base32。Pleasanter の SecretKey と同じ形（A-Z と 2-7）。
    private const string Sha1Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    [Theory]
    [InlineData(59L, "94287082", "46119246", "90693936")]
    [InlineData(1111111109L, "07081804", "68084774", "25091201")]
    [InlineData(1111111111L, "14050471", "67062674", "99943326")]
    [InlineData(1234567890L, "89005924", "91819424", "93441116")]
    [InlineData(2000000000L, "69279037", "90698825", "38618901")]
    [InlineData(20000000000L, "65353130", "77737706", "47863826")]
    public void RFC6238の試験ベクトルに一致する(long seconds, string sha1, string sha256, string sha512)
    {
        var step = TotpCode.StepOf(DateTimeOffset.FromUnixTimeSeconds(seconds));
        Assert.Equal(sha1, TotpCode.Compute(Sha1Key, step, 8, HashAlgorithmName.SHA1));
        Assert.Equal(sha256, TotpCode.Compute(Sha256Key, step, 8, HashAlgorithmName.SHA256));
        Assert.Equal(sha512, TotpCode.Compute(Sha512Key, step, 8, HashAlgorithmName.SHA512));
        // 6 桁（本体と同じ桁数・SHA-1・30 秒）は 8 桁の下 6 桁。
        Assert.Equal(sha1[2..], TotpCode.Compute(Sha1Key, step));
    }

    [Fact]
    public void Base32は大文字小文字と末尾のイコールを許し不正な文字を拒否する()
    {
        Assert.Equal(Sha1Key, TotpCode.DecodeBase32(Sha1Secret));
        Assert.Equal(Sha1Key, TotpCode.DecodeBase32(Sha1Secret.ToLowerInvariant() + "===="));
        Assert.Null(TotpCode.DecodeBase32("GEZD1"));
        Assert.Null(TotpCode.DecodeBase32("GEZD GNBV"));
        Assert.Null(TotpCode.DecodeBase32(""));
        Assert.Null(TotpCode.DecodeBase32("===="));
        Assert.Null(TotpCode.DecodeBase32(null));
    }

    [Theory]
    [InlineData(-1, true)]
    [InlineData(1, true)]
    [InlineData(-2, false)]
    [InlineData(2, false)]
    public void 許容幅は既定で前後1窓までで境界の外は通らない(int offset, bool accepted)
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1111111109);
        var step = TotpCode.StepOf(now);
        var code = TotpCode.Compute(Sha1Key, step + offset);
        var matched = TotpCode.Verify(Sha1Key, code, now);
        Assert.Equal(accepted ? step + offset : null, matched);
    }

    [Fact]
    public void 許容幅の設定が窓の数に効き0なら現在の窓だけを受け付ける()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1111111109);
        var step = TotpCode.StepOf(now);
        Assert.Null(TotpCode.Verify(Sha1Key, TotpCode.Compute(Sha1Key, step - 1), now, driftSteps: 0));
        Assert.Equal(step, TotpCode.Verify(Sha1Key, TotpCode.Compute(Sha1Key, step), now, driftSteps: 0));
        Assert.Equal(step + 2, TotpCode.Verify(Sha1Key, TotpCode.Compute(Sha1Key, step + 2), now, driftSteps: 2));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12345a")]
    [InlineData("１２３４５６")]
    [InlineData(" 94287 ")]
    public void 形式の合わないコードは窓を問わず拒否する(string? code)
    {
        Assert.Null(TotpCode.Verify(Sha1Key, code, DateTimeOffset.FromUnixTimeSeconds(59)));
    }

    private sealed class FakeStore(TotpSecret? secret = null, bool throws = false) : ITotpSecretStore
    {
        public int Reads { get; private set; }
        public Task<TotpSecret?> FindAsync(int tenantId, int userId, CancellationToken cancellationToken)
        {
            Reads++;
            return throws ? throw new TestDbException("no such column") : Task.FromResult(secret);
        }
    }

    private sealed class TestDbException(string message) : System.Data.Common.DbException(message);

    private sealed class FakeState : IBridgeState
    {
        private readonly Dictionary<string, int> _attempts = [];
        private readonly Dictionary<string, long> _steps = [];
        public Task<bool> TryAttemptAsync(string id, CancellationToken ct, int limit = 5)
        {
            _attempts[id] = _attempts.GetValueOrDefault(id) + 1;
            return Task.FromResult(_attempts[id] <= limit);
        }

        public Task ReleaseAsync(string id, CancellationToken ct)
        {
            _attempts[id] = Math.Max(0, _attempts.GetValueOrDefault(id) - 1);
            return Task.CompletedTask;
        }

        public Task CreateConsentAsync(string id, CancellationToken ct, TimeSpan? lifetime = null) => Task.CompletedTask;
        public Task<bool> ConsumeConsentAsync(string id, CancellationToken ct) => Task.FromResult(true);
        public Task<bool> TryAdvanceStepAsync(string id, long step, CancellationToken ct)
        {
            if (_steps.TryGetValue(id, out var last) && last >= step)
            {
                return Task.FromResult(false);
            }

            _steps[id] = step;
            return Task.FromResult(true);
        }
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static (TotpVerifier Verifier, FixedTime Time, FakeStore Store) Create(TotpSecret? secret, TotpOptions? options = null, bool throws = false)
    {
        var time = new FixedTime(DateTimeOffset.FromUnixTimeSeconds(1111111109));
        var store = new FakeStore(secret, throws);
        var state = new FakeState();
        return (new TotpVerifier(store, state, new LoginGuard(state), options ?? new TotpOptions { Enabled = true },
            NullLogger<TotpVerifier>.Instance, time), time, store);
    }

    private static string CodeAt(FixedTime time, int offset = 0) => TotpCode.Compute(Sha1Key, TotpCode.StepOf(time.Now) + offset);

    [Fact]
    public async Task 登録済みの利用者の正しいコードは通り同じコードの再利用は拒否される()
    {
        var (verifier, time, _) = Create(new TotpSecret(true, Sha1Secret));
        var code = CodeAt(time);
        Assert.Equal(TotpStatus.Verified, await verifier.VerifyAsync(1, 1, code, default));
        Assert.Equal(TotpStatus.Replayed, await verifier.VerifyAsync(1, 1, code, default));
        // 同じ窓の別の利用者は影響を受けない（利用者ごとに持つ）。
        Assert.Equal(TotpStatus.Verified, await verifier.VerifyAsync(1, 2, code, default));
    }

    [Fact]
    public async Task 新しい窓のコードを通したあとは古い窓のコードを許容幅の内でも拒否する()
    {
        var (verifier, time, _) = Create(new TotpSecret(true, Sha1Secret));
        Assert.Equal(TotpStatus.Verified, await verifier.VerifyAsync(1, 1, CodeAt(time, 1), default));
        Assert.Equal(TotpStatus.Replayed, await verifier.VerifyAsync(1, 1, CodeAt(time, 0), default));
        Assert.Equal(TotpStatus.Replayed, await verifier.VerifyAsync(1, 1, CodeAt(time, -1), default));
        // 時間が進めば次の窓のコードは通る。
        time.Now = time.Now.AddSeconds(60);
        Assert.Equal(TotpStatus.Verified, await verifier.VerifyAsync(1, 1, CodeAt(time, 1), default));
    }

    [Fact]
    public async Task 試行は利用者ごとに制限され上限後は正しいコードも通さない()
    {
        var (verifier, time, _) = Create(new TotpSecret(true, Sha1Secret), new TotpOptions { Enabled = true, MaxAttemptsPerUser = 3 });
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(TotpStatus.Invalid, await verifier.VerifyAsync(1, 1, "000000", default));
        }

        Assert.Equal(TotpStatus.Limited, await verifier.VerifyAsync(1, 1, CodeAt(time), default));
        Assert.Equal(TotpStatus.Verified, await verifier.VerifyAsync(1, 2, CodeAt(time), default));
    }

    [Theory]
    [InlineData(false, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")]
    [InlineData(true, null)]
    [InlineData(true, "")]
    public async Task 未登録や無効の利用者は拒否する(bool enabled, string? secret)
    {
        var (verifier, time, _) = Create(new TotpSecret(enabled, secret));
        Assert.Equal(TotpStatus.NotRegistered, await verifier.VerifyAsync(1, 1, CodeAt(time), default));
    }

    [Fact]
    public async Task 利用者が見つからないときも拒否する()
    {
        var (verifier, time, _) = Create(null);
        Assert.Equal(TotpStatus.NotRegistered, await verifier.VerifyAsync(1, 1, CodeAt(time), default));
    }

    [Fact]
    public async Task 秘密を読めない列なし等と形式不正の秘密は理由つきで使えない扱いにし通さない()
    {
        var (missing, time, _) = Create(null, throws: true);
        Assert.Equal(TotpStatus.Unavailable, await missing.VerifyAsync(1, 1, CodeAt(time), default));
        var (broken, time2, _) = Create(new TotpSecret(true, "not base32 !!"));
        Assert.Equal(TotpStatus.Unavailable, await broken.VerifyAsync(1, 1, "123456", default));
    }

    [Fact]
    public void 秘密を持つ値はToStringで中身を出さない()
    {
        Assert.DoesNotContain(Sha1Secret, new TotpSecret(true, Sha1Secret).ToString());
    }

    [Fact]
    public void 設定の検査は範囲外とEnabledなしのRequiredを拒否する()
    {
        new TotpOptions().Validate();
        Assert.Throws<InvalidOperationException>(() => new TotpOptions { DriftSteps = 3 }.Validate());
        Assert.Throws<InvalidOperationException>(() => new TotpOptions { MaxAttemptsPerUser = 0 }.Validate());
        Assert.Throws<InvalidOperationException>(() => new TotpOptions { Required = true }.Validate());
        new TotpOptions { Enabled = true, Required = true }.Validate();
    }

    [Fact]
    public void 生の設定の綴り違いと型違いを起動時に拒否する()
    {
        static IConfiguration Config(params (string, string?)[] values)
            => new ConfigurationBuilder().AddInMemoryCollection(values.Select(x => new KeyValuePair<string, string?>(x.Item1, x.Item2))).Build();
        TotpConfigCheck.Validate(Config(("Totp:Enabled", "true"), ("Totp:DriftSteps", "1")));
        TotpConfigCheck.Validate(Config());
        Assert.Throws<InvalidOperationException>(() => TotpConfigCheck.Validate(Config(("Totp:Enable", "true"))));
        Assert.Throws<InvalidOperationException>(() => TotpConfigCheck.Validate(Config(("Totp:Required", "yes"))));
        Assert.Throws<InvalidOperationException>(() => TotpConfigCheck.Validate(Config(("Totp:DriftSteps", "one"))));
    }
}
