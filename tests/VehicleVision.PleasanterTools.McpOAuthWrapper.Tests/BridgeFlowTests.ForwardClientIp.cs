using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// MCP の中継で利用者の接続元 IP を Pleasanter へ渡す設定（#424）の試験。
public sealed partial class BridgeFlowTests
{
    [Theory]
    [InlineData(false, "10.0.0.9", "203.0.113.7", true, null)]
    [InlineData(true, "10.0.0.9", "203.0.113.7", true, "203.0.113.7")]
    // 信頼していない相手が付けた X-Forwarded-For は使わず、直接の接続元を渡す。
    [InlineData(true, "198.51.100.9", "10.0.0.5", true, "198.51.100.9")]
    [InlineData(true, "198.51.100.9", "10.0.0.5", false, "198.51.100.9")]
    [InlineData(true, "::ffff:198.51.100.9", null, false, "198.51.100.9")]
    public async Task MCPの中継は設定が有効なときだけ接続元IPを1つ渡す(
        bool enabled, string peer, string? forwardedFor, bool trustProxy, string? expected)
    {
        using var factory = new BridgeFactory(
            configure: o =>
            {
                o.ForwardClientIpToMcp = enabled;
                if (trustProxy)
                {
                    o.TrustedProxyNetworks = ["10.0.0.0/24"];
                }
            },
            configureServices: s => s.AddTransient<IStartupFilter>(_ => new RemoteAddressFilter(peer)));
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        using var request = McpRequest(tokens.AccessToken);
        if (forwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", forwardedFor);
        }

        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(expected, factory.Upstream.LastForwardedFor);
    }
}
