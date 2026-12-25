using System.Net;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// MCP のパスで受け付ける通信（#432）。McpServer の <c>Auth.RequireTls</c> と同じ扱いにする。
/// 転送ヘッダーは自分では読まない。信頼するプロキシの <c>X-Forwarded-Proto</c> は、
/// この判定より前の ForwardedHeaders ミドルウェアが <see cref="HttpRequest.Scheme"/> と接続元へ反映している。
/// </summary>
internal static class TransportSecurity
{
    public static bool AllowsMcp(HttpContext context, BridgeOptions options) =>
        !options.RequireTls
        || context.Request.IsHttps
        // 同じマシンからの接続（開発・ヘルスチェック用）は HTTP でも通す。
        || (context.Connection.RemoteIpAddress is { } address && IPAddress.IsLoopback(address));
}
