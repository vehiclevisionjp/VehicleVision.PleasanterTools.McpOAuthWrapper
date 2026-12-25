using System.Globalization;
using System.Net;
using Microsoft.Extensions.Localization;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>操作の無い案内の画面（#447・#465）。表示するのは固定の文言だけで、要求の内容は載せない。</summary>
internal static class GuidePage
{
    /// <summary>画面の HTML を組み立て、この画面に必要な CSP を応答へ設定する。</summary>
    public static string Render(HttpContext context, string titleKey, params string[] paragraphKeys)
    {
        var text = context.RequestServices.GetRequiredService<IStringLocalizer<UiText>>();
        string T(string key) => WebUtility.HtmlEncode(text[key].Value);
        var assets = WebUtility.HtmlEncode(context.Request.PathBase.ToUriComponent() + "/account/assets/");
        var paragraphs = string.Join("\n            ", paragraphKeys.Select(key => $"<p>{T(key)}</p>"));
        context.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'";
        return $"""
            <!DOCTYPE html>
            <html lang="{WebUtility.HtmlEncode(CultureInfo.CurrentUICulture.Name)}">
            <head>
                <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
                <meta name="robots" content="noindex">
                <title>{T(titleKey)}</title>
                <link rel="icon" href="{assets}favicon.svg" type="image/svg+xml">
                <link rel="icon" href="{assets}biikurun-icon-32.png" type="image/png" sizes="32x32">
                <link rel="apple-touch-icon" href="{assets}biikurun-icon-180.png">
                <link rel="stylesheet" href="{assets}app-fonts.css">
                <link rel="stylesheet" href="{assets}app.css">
            </head>
            <body>
            <main class="shell">
                <section class="card" aria-labelledby="card-title">
                    <h2 id="card-title">{T(titleKey)}</h2>
                    {paragraphs}
                </section>
            </main>
            </body>
            </html>
            """;
    }
}
