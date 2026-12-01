using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

/// <summary>
/// 信頼するプロキシ（#231）の設定と、ASP.NET Core の転送ヘッダー ミドルウェアへの反映の確認。
/// ラッパー本体と同じ TrustedProxySettings.Apply で組んだ最小のパイプラインに、接続元と転送ヘッダーを与えて、実 IP・scheme・Host を見る。
/// </summary>
public class TrustedProxySettingsTests
{
    private const string IssuerHost = "wrapper.example";

    private sealed record Resolved(string Ip, string Scheme, string Host, string RemainingForwardedFor);

    private static BridgeOptions Options(string[]? addresses = null, string[]? networks = null, int limit = 1) => new()
    {
        TrustedProxyAddresses = [.. addresses ?? []],
        TrustedProxyNetworks = [.. networks ?? []],
        ForwardLimit = limit
    };

    private static async Task<Resolved> ResolveAsync(BridgeOptions options, string peer, params (string Name, string Value)[] headers)
    {
        TrustedProxySettings.Validate(options);
        using var host = await new HostBuilder().ConfigureWebHost(web => web.UseTestServer()
            .ConfigureServices(services => services.Configure<ForwardedHeadersOptions>(f => TrustedProxySettings.Apply(f, options, IssuerHost)))
            .Configure(app =>
            {
                app.Use((context, next) =>
                {
                    context.Connection.RemoteIpAddress = IPAddress.Parse(peer);
                    return next();
                });
                app.UseForwardedHeaders();
                app.Run(context =>
                {
                    var address = context.Connection.RemoteIpAddress!;
                    var ip = (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
                    return context.Response.WriteAsync($"{ip}|{context.Request.Scheme}|{context.Request.Host}|{context.Request.Headers["X-Forwarded-For"]}");
                });
            })).StartAsync();
        using var client = host.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "http://internal.local/");
        foreach (var (name, value) in headers)
        {
            request.Headers.TryAddWithoutValidation(name, value);
        }

        using var response = await client.SendAsync(request);
        var parts = (await response.Content.ReadAsStringAsync()).Split('|');
        return new(parts[0], parts[1], parts[2], parts[3]);
    }

    // 既定（ForwardLimit = 1、IP の一覧だけ）は従来の挙動と同じ: 直近のプロキシが追記した右端の 1 つだけを採る。

    [Fact]
    public async Task IPの一覧と段数1の既定は従来と同じく右端の1つだけを実IPにする()
    {
        var result = await ResolveAsync(Options(addresses: ["10.0.0.9"]), "10.0.0.9", ("X-Forwarded-For", "198.51.100.1, 203.0.113.7"));
        Assert.Equal("203.0.113.7", result.Ip);
        Assert.Equal("198.51.100.1", result.RemainingForwardedFor);
    }

    [Fact]
    public async Task IPの一覧に無い接続元からの転送ヘッダーは使わない()
    {
        var result = await ResolveAsync(Options(addresses: ["10.0.0.9"]), "10.0.0.10",
            ("X-Forwarded-For", "203.0.113.7"), ("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", IssuerHost));
        Assert.Equal("10.0.0.10", result.Ip);
        Assert.Equal("http", result.Scheme);
        Assert.Equal("internal.local", result.Host);
    }

    [Theory]
    [InlineData("10.0.0.0/24", "10.0.0.0", true)]
    [InlineData("10.0.0.0/24", "10.0.0.255", true)]
    [InlineData("10.0.0.0/24", "10.0.1.0", false)]
    [InlineData("10.0.0.0/24", "9.255.255.255", false)]
    [InlineData("10.0.0.0/8", "10.255.255.255", true)]
    [InlineData("10.0.0.0/8", "11.0.0.0", false)]
    [InlineData("147.243.0.0/16", "147.243.200.1", true)]
    [InlineData("147.243.0.0/16", "147.244.0.1", false)]
    [InlineData("10.1.2.4/30", "10.1.2.7", true)]
    [InlineData("10.1.2.4/30", "10.1.2.8", false)]
    [InlineData("2001:db8::/32", "2001:db8:ffff:ffff::1", true)]
    [InlineData("2001:db8::/32", "2001:db9::1", false)]
    [InlineData("2001:db8::/32", "2001:db7:ffff::1", false)]
    [InlineData("fc00::/7", "fd12:3456::1", true)]
    [InlineData("fc00::/7", "fe80::1", false)]
    [InlineData("10.0.0.0/24", "::ffff:10.0.0.5", true)]
    [InlineData("10.0.0.0/24", "::ffff:10.0.1.5", false)]
    public async Task CIDRの内外と境界を判定する(string network, string peer, bool trusted)
    {
        var result = await ResolveAsync(Options(networks: [network]), peer, ("X-Forwarded-For", "203.0.113.7"));
        Assert.Equal(trusted ? "203.0.113.7" : peer.Replace("::ffff:", ""), result.Ip);
    }

    [Fact]
    public async Task IPの一覧とCIDRは併用でき片方に一致すれば信頼する()
    {
        var options = Options(addresses: ["192.0.2.1"], networks: ["10.0.0.0/24"]);
        Assert.Equal("203.0.113.7", (await ResolveAsync(options, "192.0.2.1", ("X-Forwarded-For", "203.0.113.7"))).Ip);
        Assert.Equal("203.0.113.7", (await ResolveAsync(options, "10.0.0.8", ("X-Forwarded-For", "203.0.113.7"))).Ip);
        Assert.Equal("192.0.2.2", (await ResolveAsync(options, "192.0.2.2", ("X-Forwarded-For", "203.0.113.7"))).Ip);
    }

    [Theory]
    [InlineData(1, "147.243.1.2")]
    [InlineData(2, "203.0.113.50")]
    [InlineData(3, "203.0.113.50")]
    [InlineData(10, "203.0.113.50")]
    public async Task 段数ごとの実IP_FrontDoorとApplicationGatewayの連鎖(int limit, string expected)
    {
        // 利用者 → Front Door → Application Gateway → ラッパー。Front Door は利用者の IP を、Application Gateway は Front Door の IP を（IP:ポート形式で）末尾へ追記する。
        var options = Options(networks: ["10.1.0.0/24", "147.243.0.0/16"], limit: limit);
        var result = await ResolveAsync(options, "10.1.0.4", ("X-Forwarded-For", "203.0.113.50, 147.243.1.2:51234"));
        Assert.Equal(expected, result.Ip);
    }

    [Theory]
    [InlineData(1, "147.243.1.2")]
    [InlineData(2, "203.0.113.50")]
    [InlineData(10, "203.0.113.50")]
    public async Task 利用者が付けた偽のXFFが信頼するネットワーク内の値でも手前の実際の接続元で止まる(int limit, string expected)
    {
        // 利用者が「信頼するプロキシの IP」を名乗る XFF を付けても、Front Door が実際の接続元を追記するため、辿りはその手前で止まる。
        var options = Options(networks: ["10.1.0.0/24", "147.243.0.0/16"], limit: limit);
        var result = await ResolveAsync(options, "10.1.0.4", ("X-Forwarded-For", "10.1.0.99, 203.0.113.50, 147.243.1.2:51234"));
        Assert.Equal(expected, result.Ip);
    }

    [Fact]
    public async Task 段数を実際より大きくしても信頼外のアドレスで止まり偽装の値には進まない()
    {
        var options = Options(networks: ["10.1.0.0/24"], limit: 10);
        var result = await ResolveAsync(options, "10.1.0.4", ("X-Forwarded-For", "10.1.0.77, 203.0.113.50"));
        Assert.Equal("203.0.113.50", result.Ip);
    }

    [Fact]
    public async Task 信頼するプロキシが途中で途切れると段数が足りていても手前の信頼外で止まる()
    {
        // 内側の 10.1.0.0/24 だけを信頼し、Front Door の範囲を指定しない場合は、Front Door の IP が実 IP になる（利用者の IP には届かない）。
        var options = Options(networks: ["10.1.0.0/24"], limit: 5);
        var result = await ResolveAsync(options, "10.1.0.4", ("X-Forwarded-For", "203.0.113.50, 147.243.1.2:51234"));
        Assert.Equal("147.243.1.2", result.Ip);
    }

    [Theory]
    [InlineData("203.0.113.7:4711", "203.0.113.7")]
    [InlineData("[2001:db8::7]:4711", "2001:db8::7")]
    [InlineData("2001:db8::7", "2001:db8::7")]
    [InlineData("203.0.113.7", "203.0.113.7")]
    public async Task XFFのIPポート形式から実IPを取り出す(string forwardedFor, string expected)
    {
        var result = await ResolveAsync(Options(networks: ["10.1.0.0/24"]), "10.1.0.4", ("X-Forwarded-For", forwardedFor));
        Assert.Equal(expected, result.Ip);
    }

    [Fact]
    public async Task 信頼するプロキシからのHostとschemeはIssuerのホストだけ受け付ける()
    {
        var options = Options(networks: ["10.1.0.0/24"]);
        var good = await ResolveAsync(options, "10.1.0.4", ("X-Forwarded-For", "203.0.113.7"), ("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", IssuerHost));
        Assert.Equal("https", good.Scheme);
        Assert.Equal(IssuerHost, good.Host);
        var evil = await ResolveAsync(options, "10.1.0.4", ("X-Forwarded-For", "203.0.113.7"), ("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "evil.example"));
        Assert.Equal("internal.local", evil.Host);
    }

    [Fact]
    public async Task 信頼外からの偽装したXFFとXFPとXFHは段数やCIDRを増やしても効かない()
    {
        var options = Options(addresses: ["192.0.2.1"], networks: ["10.1.0.0/24"], limit: 10);
        var result = await ResolveAsync(options, "198.51.100.9",
            ("X-Forwarded-For", "10.1.0.4, 10.1.0.5"), ("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", IssuerHost));
        Assert.Equal("198.51.100.9", result.Ip);
        Assert.Equal("http", result.Scheme);
        Assert.Equal("internal.local", result.Host);
    }

    // --- 設定の検査 ---

    [Theory]
    [InlineData("10.0.0.0")]
    [InlineData("10.0.0.1/8")]
    [InlineData("abc/8")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("2001:db8::1/32")]
    [InlineData("2001:db8::/129")]
    [InlineData("::ffff:10.0.0.0/104")]
    public void 不正なCIDRは起動を拒否する(string network)
    {
        Assert.Throws<InvalidOperationException>(() => TrustedProxySettings.Validate(Options(networks: [network])));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    [InlineData("0.0.0.0/7")]
    [InlineData("::/0")]
    [InlineData("::/1")]
    [InlineData("fc00::/6")]
    public void 信頼を広げすぎるCIDRは起動を拒否する(string network)
    {
        var error = Assert.Throws<InvalidOperationException>(() => TrustedProxySettings.Validate(Options(networks: [network])));
        Assert.Contains("広すぎる", error.Message);
    }

    [Theory]
    [InlineData("10.0.0.0/8")]
    [InlineData("172.16.0.0/12")]
    [InlineData("147.243.0.0/16")]
    [InlineData("203.0.113.8/29")]
    [InlineData("203.0.113.7/32")]
    [InlineData("fc00::/7")]
    [InlineData("2001:db8::/32")]
    [InlineData("2001:db8::1/128")]
    public void 実在しうるCIDRは受け付ける(string network)
    {
        TrustedProxySettings.Validate(Options(networks: [network]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(11)]
    [InlineData(int.MaxValue)]
    public void 範囲外の転送の段数は起動を拒否する(int limit)
    {
        Assert.Throws<InvalidOperationException>(() => TrustedProxySettings.Validate(Options(networks: ["10.0.0.0/8"], limit: limit)));
    }

    [Fact]
    public void 信頼するプロキシがないのに段数だけ増やす設定は起動を拒否する()
    {
        Assert.Throws<InvalidOperationException>(() => TrustedProxySettings.Validate(Options(limit: 2)));
        TrustedProxySettings.Validate(Options(limit: 1));
        TrustedProxySettings.Validate(Options());
    }

    [Fact]
    public void IPの一覧の不正な値は起動を拒否する()
    {
        Assert.Throws<InvalidOperationException>(() => TrustedProxySettings.Validate(Options(addresses: ["10.0.0.0/24"])));
        Assert.Throws<InvalidOperationException>(() => TrustedProxySettings.Validate(Options(addresses: ["proxy.local"])));
    }

    [Fact]
    public void 未設定は従来どおり信頼するプロキシなしで段数1()
    {
        var options = new BridgeOptions();
        Assert.False(options.UsesTrustedProxy);
        Assert.Equal(1, options.ForwardLimit);
        TrustedProxySettings.Validate(options);
    }

    [Theory]
    [InlineData("TrustedProxyNetworks", "10.0.0.0/8")]
    [InlineData("TrustedProxyAddresses", "10.0.0.1")]
    [InlineData("ForwardLimit", "two")]
    [InlineData("ForwardLimit", "1.5")]
    public void 設定の生の値の誤りは黙って捨てず起動を拒否する(string key, string value)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { [key] = value }).Build();
        Assert.Throws<InvalidOperationException>(() => TrustedProxySettings.ValidateRaw(configuration));
    }

    [Fact]
    public void 配列と整数で書かれた設定は生の値の検査を通り結合される()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["TrustedProxyNetworks:0"] = "10.0.0.0/8",
            ["TrustedProxyNetworks:1"] = "2001:db8::/32",
            ["ForwardLimit"] = "3"
        }).Build();
        TrustedProxySettings.ValidateRaw(configuration);
        var bound = configuration.Get<BridgeOptions>()!;
        Assert.Equal(["10.0.0.0/8", "2001:db8::/32"], bound.TrustedProxyNetworks);
        Assert.Equal(3, bound.ForwardLimit);
        Assert.True(bound.UsesTrustedProxy);
    }
}
