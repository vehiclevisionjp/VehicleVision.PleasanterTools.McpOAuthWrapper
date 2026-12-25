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
        var html = GuidePage.Render(context, "McpGuideTitle", "McpGuideBody", "McpGuideRegister");
        context.Response.ContentType = "text/html; charset=utf-8";
        return context.Response.WriteAsync(html, context.RequestAborted);
    }
}
