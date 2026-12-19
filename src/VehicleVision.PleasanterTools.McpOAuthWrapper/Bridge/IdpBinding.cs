using System.Security.Cryptography;
using System.Text;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// IdP 連携（OIDC・SAML）の完了の票を、IdP の応答を受けたブラウザーに結ぶ（#330）。
// 応答を受けた時点で、ブラウザー固有の Cookie（乱数）を付け、そのハッシュだけを票に入れる。完了の受け口は Cookie と票の一致を確かめる。
// Cookie の名前は流れ（票の使い捨ての値）ごとに分け、同じブラウザーで複数の IdP・タブの流れを同時に開いても互いを壊さない。
// Path は完了の受け口に限り、有効期間は票と同じ 2 分。値は乱数だけで、利用者・クレームの情報は含めない。
internal static class IdpBinding
{
    private const string NamePrefix = "McpBridge.Bind.";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    private static string CookieName(HttpRequest request, string nonce)
        => (request.IsHttps ? "__Secure-" : "") + NamePrefix + nonce[..Math.Min(16, nonce.Length)];

    private static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private static CookieOptions Options(HttpRequest request, string completePath, SameSiteMode sameSite, TimeSpan? maxAge) => new()
    {
        HttpOnly = true, Secure = request.IsHttps, SameSite = request.IsHttps ? sameSite : SameSiteMode.Lax,
        Path = request.PathBase + completePath, MaxAge = maxAge, IsEssential = true
    };

    // Cookie を付け、票に入れる値（ハッシュ）を返す。
    // sameSite は、応答を受ける要求の種類で決める。OIDC のコールバックは IdP からの GET のリダイレクトなので Lax で付けられる。
    // SAML の ACS は IdP からのクロスサイトの POST で、Lax・Strict の Cookie は付けられないため None（HTTPS のみ）にする。
    public static string Issue(HttpContext context, string nonce, string completePath, SameSiteMode sameSite)
    {
        var value = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        context.Response.Cookies.Append(CookieName(context.Request, nonce), value, Options(context.Request, completePath, sameSite, Lifetime));
        return Hash(value);
    }

    // Cookie が票の値と一致すること。Cookie がない・票に値がない（結びの導入前の票）・不一致は拒否する。
    public static bool Matches(HttpRequest request, string nonce, string? expected)
    {
        if (string.IsNullOrEmpty(expected) || !request.Cookies.TryGetValue(CookieName(request, nonce), out var value) || string.IsNullOrEmpty(value))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(Hash(value)), Encoding.UTF8.GetBytes(expected));
    }

    public static void Clear(HttpContext context, string nonce, string completePath)
        => context.Response.Cookies.Delete(CookieName(context.Request, nonce), Options(context.Request, completePath, SameSiteMode.Lax, null));
}
