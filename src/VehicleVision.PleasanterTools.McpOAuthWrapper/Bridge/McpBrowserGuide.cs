using System.Globalization;
using System.Net;
using Microsoft.Extensions.Localization;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>ブラウザで <c>/mcp</c> を開いた人に返す案内の画面（#447）。製品名や設定の値は載せない。</summary>
internal static class McpBrowserGuide
{
    /// <summary>
    /// ブラウザの画面遷移で、資格情報がなく、本文を書く前の 401 のときだけ真。
    /// MCP クライアントは <c>Accept</c> に <c>text/html</c> を含めないので、対象にならない。
    /// </summary>
    public static bool IsNeeded(HttpContext context)
        => context.Response.StatusCode == StatusCodes.Status401Unauthorized
            && !context.Response.HasStarted
            && HttpMethods.IsGet(context.Request.Method)
            && !context.Request.Headers.ContainsKey("Authorization")
            && context.Request.GetTypedHeaders().Accept.Any(value => value.MediaType.Equals("text/html", StringComparison.OrdinalIgnoreCase));

    public static Task WriteAsync(HttpContext context)
    {
        var text = context.RequestServices.GetRequiredService<IStringLocalizer<UiText>>();
        string T(string key) => WebUtility.HtmlEncode(text[key].Value);
        var assets = WebUtility.HtmlEncode(context.Request.PathBase.ToUriComponent() + "/account/assets/");
        var html = $"""
            <!DOCTYPE html>
            <html lang="{WebUtility.HtmlEncode(CultureInfo.CurrentUICulture.Name)}">
            <head>
                <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
                <meta name="robots" content="noindex">
                <title>{T("McpGuideTitle")}</title>
                <link rel="icon" href="{assets}favicon.svg" type="image/svg+xml">
                <link rel="icon" href="{assets}biikurun-icon-32.png" type="image/png" sizes="32x32">
                <link rel="apple-touch-icon" href="{assets}biikurun-icon-180.png">
                <link rel="stylesheet" href="{assets}app-fonts.css">
                <link rel="stylesheet" href="{assets}app.css">
            </head>
            <body>
            <main class="shell">
                <section class="card" aria-labelledby="card-title">
                    <h2 id="card-title">{T("McpGuideTitle")}</h2>
                    <p>{T("McpGuideBody")}</p>
                    <p>{T("McpGuideRegister")}</p>
                </section>
            </main>
            </body>
            </html>
            """;
        context.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'";
        context.Response.ContentType = "text/html; charset=utf-8";
        return context.Response.WriteAsync(html, context.RequestAborted);
    }
}
