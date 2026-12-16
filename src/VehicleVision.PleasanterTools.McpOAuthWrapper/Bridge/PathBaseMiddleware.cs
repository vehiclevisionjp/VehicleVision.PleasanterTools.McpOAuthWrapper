using System.Text.RegularExpressions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// Issuer のサブパス（例 /wrapper）を PathBase として扱う。以降のルーティングはルート配置と同じパスで行い、
// 生成する URL（リンク・フォーム・リダイレクト・Cookie の Path）は PathBase を付ける。
// - 要求にサブパスが付いて届く（nginx が接頭辞を保つ構成）: 接頭辞を PathBase へ移す
// - IIS のサブアプリなど、ホストが PathBase を設定済み: そのまま
// - プロキシが接頭辞を外して届く: 外された接頭辞とみなし、PathBase を設定する
// - ルートの発見用 URL（RFC 8414・RFC 9728 のパス挿入形式。例 /.well-known/oauth-authorization-server/wrapper）: 同じサブパスのものだけ、
//   サブパス内の発見用 URL として扱う（他のサブパスのものは通さない）
public sealed partial class PathBaseMiddleware(RequestDelegate next, string pathBase, string mcpPath)
{
    private readonly PathString _base = new(pathBase);

    [GeneratedRegex(@"^/\.well-known/(oauth-authorization-server|openid-configuration|oauth-protected-resource)(/.*)?$", RegexOptions.CultureInvariant)]
    private static partial Regex WellKnown();

    public Task InvokeAsync(HttpContext context)
    {
        var request = context.Request;
        if (request.PathBase.HasValue && string.Equals(request.PathBase.Value, _base.Value, StringComparison.OrdinalIgnoreCase))
        {
            NormalizeRoot(request);
            return next(context);
        }

        if (WellKnown().Match(request.Path.Value ?? "") is { Success: true } wellKnown && wellKnown.Groups[2].Success)
        {
            var suffix = wellKnown.Groups[2].Value;
            var name = wellKnown.Groups[1].Value;
            var resource = suffix.Equals(_base.Value + mcpPath, StringComparison.OrdinalIgnoreCase);
            if (suffix.Equals(_base.Value, StringComparison.OrdinalIgnoreCase) || (name == "oauth-protected-resource" && resource))
            {
                request.PathBase = _base;
                request.Path = "/.well-known/" + name;
                return next(context);
            }

            // 別のサブパスを指すルートの発見用 URL は、このアプリのものではない。
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        }

        if (request.Path.StartsWithSegments(_base, StringComparison.OrdinalIgnoreCase, out var remaining))
        {
            request.PathBase = request.PathBase.Add(_base);
            request.Path = remaining;
        }
        else
        {
            // 接頭辞を外して届いた場合。
            request.PathBase = request.PathBase.Add(_base);
        }

        NormalizeRoot(request);
        return next(context);
    }

    private void NormalizeRoot(HttpRequest request)
    {
        if (mcpPath == "/" && !request.Path.HasValue)
        {
            request.Path = "/";
        }
    }
}
