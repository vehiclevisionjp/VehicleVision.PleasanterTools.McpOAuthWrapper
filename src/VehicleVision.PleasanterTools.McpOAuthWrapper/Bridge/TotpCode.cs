using System.Security.Cryptography;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// TOTP（RFC 6238）の計算。.NET 標準の HMAC だけで実装し、パッケージに依存しない。
/// 状態を持たず、秘密・コードをログへ出さない。API キーモード（#298）と、あとの ID／パスワードモード（#239）から共有する。
/// </summary>
public static class TotpCode
{
    public const int Digits = 6;
    public const int PeriodSeconds = 30;

    // 秘密は Base32（RFC 4648、A-Z と 2-7）。小文字と末尾の = は許し、そのほかの文字を含むものは null（不正）。
    public static byte[]? DecodeBase32(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            return null;
        }

        var text = secret.Trim().TrimEnd('=').ToUpperInvariant();
        if (text.Length == 0)
        {
            return null;
        }

        var bytes = new List<byte>(text.Length * 5 / 8);
        var buffer = 0;
        var bits = 0;
        foreach (var c in text)
        {
            var value = c is >= 'A' and <= 'Z' ? c - 'A' : c is >= '2' and <= '7' ? c - '2' + 26 : -1;
            if (value < 0)
            {
                return null;
            }

            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                bytes.Add((byte)((buffer >> bits) & 0xFF));
            }
        }

        return bytes.Count == 0 ? null : bytes.ToArray();
    }

    public static long StepOf(DateTimeOffset time, int periodSeconds = PeriodSeconds) => time.ToUnixTimeSeconds() / periodSeconds;

    // 時間窓の番号 step に対するコード（先頭の 0 を含む桁数固定）。HOTP（RFC 4226）の動的切り詰め。
    public static string Compute(byte[] key, long step, int digits = Digits, HashAlgorithmName? algorithm = null)
    {
        var counter = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, step);
        var hash = Hmac(algorithm ?? HashAlgorithmName.SHA1, key, counter);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        var modulus = 1;
        for (var i = 0; i < digits; i++)
        {
            modulus *= 10;
        }

        return (binary % modulus).ToString().PadLeft(digits, '0');
    }

    /// <summary>
    /// now の時間窓を中心に、前後 driftSteps 個ぶんの窓でコードを照合し、一致した窓の番号を返す（一致なしは null）。
    /// すべての窓を最後まで比べる（一致で早く抜けず、比較は固定時間）。
    /// </summary>
    public static long? Verify(byte[] key, string? code, DateTimeOffset now, int driftSteps = 1, int digits = Digits, HashAlgorithmName? algorithm = null)
    {
        if (code is null || code.Length != digits || !code.All(char.IsAsciiDigit) || driftSteps < 0)
        {
            return null;
        }

        var current = StepOf(now);
        long? matched = null;
        var given = System.Text.Encoding.ASCII.GetBytes(code);
        for (var offset = -driftSteps; offset <= driftSteps; offset++)
        {
            var expected = System.Text.Encoding.ASCII.GetBytes(Compute(key, current + offset, digits, algorithm));
            if (CryptographicOperations.FixedTimeEquals(given, expected))
            {
                matched = current + offset;
            }
        }

        return matched;
    }

    private static byte[] Hmac(HashAlgorithmName algorithm, byte[] key, byte[] data)
    {
        if (algorithm == HashAlgorithmName.SHA256)
        {
            return HMACSHA256.HashData(key, data);
        }

        if (algorithm == HashAlgorithmName.SHA512)
        {
            return HMACSHA512.HashData(key, data);
        }

        return HMACSHA1.HashData(key, data);
    }
}
