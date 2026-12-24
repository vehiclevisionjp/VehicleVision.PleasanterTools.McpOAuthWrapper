using System.Net;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ブラウザで /mcp を開いたときの案内の画面（#447）。
public sealed partial class BridgeFlowTests
{
    private const string BrowserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

    [Fact]
    public async Task ブラウザでMCPを開くと401のまま案内の画面を返す()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/mcp");
        request.Headers.Accept.ParseAdd(BrowserAccept);
        request.Headers.AcceptLanguage.ParseAdd("ja");
        using var response = await browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("resource_metadata=", response.Headers.WwwAuthenticate.ToString());
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("style-src 'self'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Contains("MCP の接続先です", WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync()));
    }

    [Theory]
    [InlineData("GET", "text/event-stream", null)]
    [InlineData("GET", "*/*", null)]
    [InlineData("POST", BrowserAccept, null)]
    [InlineData("GET", BrowserAccept, "invalid-token")]
    public async Task ブラウザの画面遷移でない要求には案内の画面を返さない(string method, string accept, string? token)
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        using var request = new HttpRequestMessage(new HttpMethod(method), "/mcp");
        request.Headers.Accept.ParseAdd(accept);
        if (token is not null)
        {
            request.Headers.Authorization = new("Bearer", token);
        }

        using var response = await browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotEqual("text/html", response.Content.Headers.ContentType?.MediaType);
    }
}
