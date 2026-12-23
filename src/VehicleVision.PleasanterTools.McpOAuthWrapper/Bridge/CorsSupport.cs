using System.Text;
using Microsoft.Extensions.Primitives;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// ブラウザ上の MCP クライアント（SPA）向けの CORS（#392）。EnableCors が true のときだけ使う。
/// 許可する Origin は、MCP パスの Origin 検査と同じ一覧（AllowedOrigins の完全一致と、Issuer と同一の Origin）。
/// Cookie に依存しないため Access-Control-Allow-Credentials は付けない。姉妹製品の McpServer と外から見て同じ動作にそろえる。
/// </summary>
public static class CorsSupport
{
    public const string AllowMethods = "GET, POST, DELETE, OPTIONS";
    public const string ExposeHeaders = "WWW-Authenticate, Mcp-Session-Id";
    public const string MaxAge = "600";

    // プリフライトで許可するヘッダーの語彙。応答には、要求されたもののうちこの語彙にあるものだけを、この順と綴りで返す。
    private static readonly string[] AllowedHeaderVocabulary =
        ["Authorization", "Content-Type", "Accept", "Mcp-Protocol-Version", "Mcp-Session-Id", "Last-Event-ID"];

    public static bool IsAllowedOrigin(StringValues origin, BridgeOptions options)
    {
        if (origin.Count != 1)
        {
            return false;
        }

        var value = origin.ToString();
        return value == new Uri(options.Issuer).GetLeftPart(UriPartial.Authority)
            || options.AllowedOrigins.Contains(value, StringComparer.Ordinal);
    }

    public static bool IsMcpPath(PathString path, BridgeOptions options)
        => string.Equals((path.Value ?? "").TrimEnd('/'), options.McpPath.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    /// <summary>CORS の対象のパス。認可画面（/connect/authorize）・ログイン・同意・/account・管理画面は対象にしない。</summary>
    public static bool IsTarget(PathString path, BridgeOptions options)
        => IsMcpPath(path, options)
            || path.Equals("/connect/token", StringComparison.OrdinalIgnoreCase)
            || path.Equals("/connect/revoke", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase)
            || (options.AllowDynamicClientRegistration && path.Equals("/connect/register", StringComparison.OrdinalIgnoreCase));

    public static bool IsPreflight(HttpRequest request)
        => HttpMethods.IsOptions(request.Method)
            && request.Headers.ContainsKey("Origin")
            && request.Headers.ContainsKey("Access-Control-Request-Method");

    /// <summary>プリフライトへ応答する。許可しない Origin は 403 で、CORS のヘッダーを付けない。</summary>
    public static bool WritePreflight(HttpContext context, BridgeOptions options)
    {
        var origin = context.Request.Headers.Origin;
        if (!IsAllowedOrigin(origin, options))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return false;
        }

        var headers = context.Response.Headers;
        headers.AccessControlAllowOrigin = origin.ToString();
        headers.Append("Vary", "Origin");
        headers.AccessControlAllowMethods = AllowMethods;
        var allowed = AllowedRequestHeaders(context.Request.Headers.AccessControlRequestHeaders, options.DirectApiKey.Enabled);
        if (allowed.Length > 0)
        {
            headers.AccessControlAllowHeaders = allowed;
        }

        headers.AccessControlMaxAge = MaxAge;
        context.Response.StatusCode = StatusCodes.Status204NoContent;
        return true;
    }

    /// <summary>実際の要求（プリフライト以外）の応答に付けるヘッダー。</summary>
    public static void AddResponseHeaders(HttpResponse response, string origin)
    {
        response.Headers.AccessControlAllowOrigin = origin;
        response.Headers.Append("Vary", "Origin");
        response.Headers.AccessControlExposeHeaders = ExposeHeaders;
    }

    public static string AllowedRequestHeaders(StringValues requested, bool allowApiKey = false)
    {
        var names = requested.SelectMany(value => (value ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        // X-API-Key は、API キーでの直接接続（#428）を有効にしたときだけ許可する。
        IEnumerable<string> vocabulary = allowApiKey
            ? AllowedHeaderVocabulary.Append(DirectApiKeyAuthenticationHandler.HeaderName) : AllowedHeaderVocabulary;
        return string.Join(", ", vocabulary.Where(names.Contains));
    }

    /// <summary>ログに出す Origin。改行などの制御文字を除き、長さを抑える（ログの偽装を防ぐ）。</summary>
    public static string ForLog(StringValues origin)
    {
        var builder = new StringBuilder();
        foreach (var c in origin.ToString())
        {
            if (!char.IsControl(c) && c is not '\u2028' and not '\u2029')
            {
                builder.Append(c);
            }

            if (builder.Length >= 200)
            {
                break;
            }
        }

        return builder.ToString();
    }
}
