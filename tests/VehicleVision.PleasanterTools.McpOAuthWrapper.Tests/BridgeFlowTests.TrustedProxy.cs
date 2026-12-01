using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 信頼するプロキシの CIDR と転送の段数（#231）が、ログイン再利用モードの接続元 IP の受け渡しまで通ることの試験。
public sealed partial class BridgeFlowTests
{
    private static async Task<string?> ForwardedClientIpAsync(string peer, string forwardedFor, Action<BridgeOptions> configure)
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier, configure: configure,
            services: s => s.AddTransient<IStartupFilter>(_ => new RemoteAddressFilter(peer)));
        using var browser = SessionBrowser(factory);
        using var start = await browser.GetAsync(AuthorizationUrl());
        using var request = new HttpRequestMessage(HttpMethod.Get, start.Headers.Location);
        request.Headers.Add("X-Forwarded-For", forwardedFor);
        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return verifier.LastIp;
    }

    [Theory]
    [InlineData(1, "10.0.0.20")]
    [InlineData(2, "203.0.113.7")]
    [InlineData(3, "203.0.113.7")]
    public async Task CIDRと段数で得た実IPをログイン再利用モードがPleasanterへ渡す(int limit, string expected)
    {
        var ip = await ForwardedClientIpAsync("10.0.0.9", "203.0.113.7, 10.0.0.20:5000",
            o => { o.TrustedProxyNetworks = ["10.0.0.0/24"]; o.ForwardLimit = limit; });
        Assert.Equal(expected, ip);
    }

    [Fact]
    public async Task 信頼するCIDRの外から偽装したXFFを付けても渡すIPは実際の接続元のまま()
    {
        var ip = await ForwardedClientIpAsync("198.51.100.9", "10.0.0.5, 203.0.113.7",
            o => { o.TrustedProxyNetworks = ["10.0.0.0/24"]; o.ForwardLimit = 5; });
        Assert.Equal("198.51.100.9", ip);
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("10.0.0.0")]
    public void 不正または広すぎるCIDRではラッパーが起動しない(string network)
    {
        using var factory = new BridgeFactory(configure: o => o.TrustedProxyNetworks = [network]);
        Assert.Throws<InvalidOperationException>(() => factory.Browser());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(11)]
    public void 範囲外の段数ではラッパーが起動しない(int limit)
    {
        using var factory = new BridgeFactory(configure: o => { o.TrustedProxyNetworks = ["10.0.0.0/8"]; o.ForwardLimit = limit; });
        Assert.Throws<InvalidOperationException>(() => factory.Browser());
    }

    [Fact]
    public void CIDRだけの指定でも転送ヘッダーのミドルウェアに反映される()
    {
        using var factory = new BridgeFactory(configure: o => { o.TrustedProxyNetworks = ["10.0.0.0/24", "2001:db8::/32"]; o.ForwardLimit = 3; });
        using var browser = factory.Browser();
        var forwarded = factory.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<Microsoft.AspNetCore.Builder.ForwardedHeadersOptions>>().Value;
        Assert.Equal(3, forwarded.ForwardLimit);
        Assert.Empty(forwarded.KnownProxies);
        Assert.Equal(2, forwarded.KnownIPNetworks.Count);
    }
}
