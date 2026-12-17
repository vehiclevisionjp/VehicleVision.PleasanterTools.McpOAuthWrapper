using System.Net;
using System.Text.RegularExpressions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

/// <summary>画面の HTML から、利用者に見える本文だけを取り出す試験用の補助。</summary>
internal static partial class VisibleHtml
{
    // 属性（hidden の値・URL のクエリ・nonce など乱数が入る所）、head、script、style、コメントを除き、タグも取り除く。
    public static string Text(string html)
    {
        var withoutBlocks = NonVisibleBlocks().Replace(html, " ");
        var withoutTags = Tags().Replace(withoutBlocks, " ");
        return WebUtility.HtmlDecode(withoutTags);
    }

    [GeneratedRegex(@"<!--.*?-->|<head\b.*?</head\s*>|<script\b.*?</script\s*>|<style\b.*?</style\s*>", RegexOptions.Singleline | RegexOptions.IgnoreCase)]
    private static partial Regex NonVisibleBlocks();

    [GeneratedRegex(@"<[^>]*>", RegexOptions.Singleline)]
    private static partial Regex Tags();
}

public class VisibleHtmlTests
{
    [Fact]
    public void 属性やheadやscriptの乱数は除き本文だけを返す()
    {
        const string html = """
            <html><head><link href="/a.css?v=403xyz"><style>.x{width:403px}</style></head>
            <body><p class="c403">接続を確認できません。</p><!-- 403 -->
            <form action="/f?state=403"><input type="hidden" name="ticket" value="a403b">
            <a href="/x?v=403">戻る</a></form><script>var t="403";</script></body></html>
            """;
        var text = VisibleHtml.Text(html);
        Assert.Contains("接続を確認できません。", text);
        Assert.Contains("戻る", text);
        Assert.DoesNotContain("403", text);
    }

    [Fact]
    public void 本文に状態コードが出ていれば検出できる()
    {
        var text = VisibleHtml.Text("<body><p>エラー 403 です &amp; <b>403</b></p><input type=\"hidden\" value=\"x\"></body>");
        Assert.Contains("403", text);
        Assert.Contains("&", text);
    }
}
