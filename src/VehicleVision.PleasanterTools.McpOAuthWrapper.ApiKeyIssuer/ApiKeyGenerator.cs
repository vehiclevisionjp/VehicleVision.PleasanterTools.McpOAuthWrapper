using System.Security.Cryptography;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer;

/// <summary>
/// API キーの値を作る。形式は本体と同じ 128 文字の小文字の 16 進（形式だけを合わせ、本体のコードは使わない）。
/// 暗号用の乱数 512 ビットを 16 進にする。
/// </summary>
public static class ApiKeyGenerator
{
    public const int Length = 128;

    public static string Create() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(Length / 2));
}
