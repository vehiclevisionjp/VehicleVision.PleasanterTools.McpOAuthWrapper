using System.Security.Cryptography;
using System.Text;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

/// <summary>
/// API キーの値を作る。形式は本体と同じ 128 文字の小文字の 16 進（形式だけを合わせ、本体のコードは使わない）。
/// 暗号用の乱数 512 ビットを 16 進にする。
/// </summary>
public static class ApiKeyGenerator
{
    public const int Length = 128;

    public static string Create() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(Length / 2));
}

/// <summary>
/// 証左に残すキーのフィンガープリント。HMAC-SHA256(秘密, "apikey-issue|" + キー) の 16 進小文字の先頭 32 文字
/// （McpServer と同じ式。#388）。秘密を知らなければ、証左からキーを推測・照合できない。
/// 秘密を知る管理者は、DB のキーから同じ値を計算して、どの発行のキーかを確かめられる。
/// </summary>
public static class KeyFingerprint
{
    /// <summary>秘密の最小の長さ（バイト。16 進で 32 文字）。</summary>
    public const int MinimumSecretBytes = 16;

    public const int Length = 32;

    public static string Compute(ReadOnlySpan<byte> secret, string apiKey)
        => Convert.ToHexStringLower(HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes("apikey-issue|" + apiKey)))[..Length];

    /// <summary>16 進の秘密を読む。読めない・短いときは null（値はどこにも出さない）。</summary>
    public static byte[]? ParseSecret(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex))
        {
            return null;
        }

        try
        {
            var bytes = Convert.FromHexString(hex.Trim());
            return bytes.Length >= MinimumSecretBytes ? bytes : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
