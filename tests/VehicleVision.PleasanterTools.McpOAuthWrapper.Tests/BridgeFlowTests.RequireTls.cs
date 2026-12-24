using System.Net;
using Microsoft.Extensions.DependencyInjection;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// MCP のパスの HTTPS 必須（RequireTls。#432）の試験。
public sealed partial class BridgeFlowTests
{
    private static BridgeFactory TlsFactory(string? peer, Action<BridgeOptions>? more = null)
        => new(issuer: "https://localhost/", configure: o =>
        {
            o.DirectApiKey.Enabled = true;
            more?.Invoke(o);
        }, configureServices: s =>
        {
            if (peer is not null)
            {
                s.AddSingleton<Microsoft.AspNetCore.Hosting.IStartupFilter>(new RemoteAddressFilter(peer));
            }
        });

    private static HttpClient SchemeClient(BridgeFactory factory, string scheme)
        => factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        { BaseAddress = new Uri(scheme + "://localhost"), AllowAutoRedirect = false });

    private static HttpRequestMessage ForwardedKeyRequest(string? forwardedFor, string? forwardedProto)
    {
        var request = KeyRequest("original-key");
        if (forwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", forwardedFor);
        }

        if (forwardedProto is not null)
        {
            request.Headers.Add("X-Forwarded-Proto", forwardedProto);
        }

        return request;
    }

    [Theory]
    [InlineData("https", "198.51.100.7", true)]
    [InlineData("http", "198.51.100.7", false)]
    [InlineData("http", null, false)]
    [InlineData("http", "127.0.0.1", true)]
    [InlineData("http", "::1", true)]
    [InlineData("http", "::ffff:127.0.0.1", true)]
    public async Task MCPのパスは既定でHTTPSか同じマシンからの接続だけを受ける(string scheme, string? peer, bool allowed)
    {
        using var factory = TlsFactory(peer);
        using var browser = SchemeClient(factory, scheme);
        Assert.Equal(allowed ? HttpStatusCode.OK : HttpStatusCode.BadRequest, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Equal(allowed ? 1 : 0, factory.Upstream.Keys.Count);
    }

    [Theory]
    // 信頼するプロキシの X-Forwarded-Proto だけを使う。
    [InlineData("10.0.0.1", "203.0.113.7", "https", true)]
    [InlineData("10.0.0.1", "203.0.113.7", "http", false)]
    [InlineData("10.0.0.1", "203.0.113.7", null, false)]
    // 信頼していない接続元が付けた X-Forwarded-Proto・X-Forwarded-For は使わない。
    [InlineData("198.51.100.7", null, "https", false)]
    [InlineData("198.51.100.7", "127.0.0.1", "https", false)]
    [InlineData("198.51.100.7", "127.0.0.1", null, false)]
    public async Task 信頼するプロキシのHTTPSの指定だけを受ける(string peer, string? forwardedFor, string? forwardedProto, bool allowed)
    {
        using var factory = TlsFactory(peer, o => o.TrustedProxyAddresses = ["10.0.0.1"]);
        using var browser = SchemeClient(factory, "http");
        Assert.Equal(allowed ? HttpStatusCode.OK : HttpStatusCode.BadRequest,
            await StatusAsync(browser, ForwardedKeyRequest(forwardedFor, forwardedProto)));
    }

    [Fact]
    public async Task 同じマシンの信頼するプロキシが中継する外部からのHTTPは拒否する()
    {
        using var factory = TlsFactory("127.0.0.1", o => o.TrustedProxyAddresses = ["127.0.0.1"]);
        using var browser = SchemeClient(factory, "http");
        Assert.Equal(HttpStatusCode.BadRequest, await StatusAsync(browser, ForwardedKeyRequest("198.51.100.7", "http")));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, ForwardedKeyRequest("198.51.100.7", "https")));
    }

    [Fact]
    public async Task プロキシを信頼する設定がなければXForwardedProtoを使わない()
    {
        using var factory = TlsFactory("198.51.100.7");
        using var browser = SchemeClient(factory, "http");
        Assert.Equal(HttpStatusCode.BadRequest, await StatusAsync(browser, ForwardedKeyRequest(null, "https")));
        Assert.Empty(factory.Upstream.Keys);
    }

    [Fact]
    public async Task RequireTlsをfalseにするとMCPのパスだけHTTPを受ける()
    {
        using var factory = TlsFactory("198.51.100.7", o => o.RequireTls = false);
        using var browser = SchemeClient(factory, "http");
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
        // 認可・トークン・探索などは HTTPS のまま。
        using var metadata = await browser.GetAsync("/.well-known/openid-configuration");
        Assert.Equal(HttpStatusCode.BadRequest, metadata.StatusCode);
        using var token = await browser.PostAsync("/connect/token", new FormUrlEncodedContent([]));
        Assert.Equal(HttpStatusCode.BadRequest, token.StatusCode);
    }

    [Fact]
    public async Task MCP以外のパスは同じマシンからでもHTTPを受けない()
    {
        using var factory = TlsFactory("127.0.0.1");
        using var browser = SchemeClient(factory, "http");
        using var metadata = await browser.GetAsync("/.well-known/openid-configuration");
        Assert.Equal(HttpStatusCode.BadRequest, metadata.StatusCode);
    }
}
