using System.Globalization;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// 認証の新しさ（RequireRecentAuthentication。#345）。署名検証済みの ID トークンの auth_time が、このラッパーが認可要求を出した時刻
// （保護された状態に入れた値）から時計のずれの許容を引いた時刻より後であることを確かめる。SAML の saml_authn_instant_* と対になる分類を返す。
public static class OidcAuthTimeRules
{
    // 認可要求を出した時刻（UTC のミリ秒の UNIX 時刻）を入れる、保護された状態（AuthenticationProperties）の項目名。
    public const string IssuedItem = "authIssuedMs";

    // 検証に通れば null、拒否なら固定の分類（値は含めない）。
    public static string? Check(IReadOnlyList<string> authTimes, string? issuedMs, TimeSpan clockSkew, DateTimeOffset now)
    {
        if (authTimes.Count == 0)
        {
            return "oidc_auth_time_missing";
        }

        if (authTimes.Count != 1)
        {
            return "oidc_auth_time_ambiguous";
        }

        if (!long.TryParse(issuedMs, NumberStyles.None, CultureInfo.InvariantCulture, out var issuedUnixMs) || issuedUnixMs <= 0)
        {
            return "oidc_auth_time_no_baseline";
        }

        // JSON の数値でも文字列でも受ける。秒（小数可）の有限な値だけを解釈する。
        if (!double.TryParse(authTimes[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds)
            || double.IsNaN(seconds) || Math.Abs(seconds) > 1e11)
        {
            return "oidc_auth_time_invalid";
        }

        // auth_time は秒の精度（切り捨て）で来るので、発行時刻も秒へ切り捨ててから比べる（同じ秒の認証を古いと誤判定しない）。
        var issued = DateTimeOffset.FromUnixTimeSeconds(issuedUnixMs / 1000);
        var authenticated = DateTimeOffset.UnixEpoch.AddSeconds(seconds);
        if (authenticated <= issued - clockSkew)
        {
            return "oidc_auth_time_stale";
        }

        if (authenticated > now + clockSkew)
        {
            return "oidc_auth_time_future";
        }

        return null;
    }
}
