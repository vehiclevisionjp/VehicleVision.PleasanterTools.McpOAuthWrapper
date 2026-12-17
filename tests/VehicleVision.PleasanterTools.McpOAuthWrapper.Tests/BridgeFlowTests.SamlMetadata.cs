using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// SAML 連携ログインモード（#255）の、IdP のメタデータの取得・更新・失敗時の試験。メタデータは試験用の小さな HTTP サーバー（ループバック）が返す。
public sealed partial class BridgeFlowTests
{
    private sealed class SamlClock : TimeProvider
    {
        private DateTimeOffset now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(TimeSpan span) => now += span;
    }

    private sealed class MetadataServer : IAsyncDisposable
    {
        private readonly WebApplication app;
        public Func<string> Body { get; set; } = () => "";
        public int Status { get; set; } = 200;
        public int Requests;
        public string Url { get; private set; } = "";

        private MetadataServer(WebApplication app) => this.app = app;

        public static async Task<MetadataServer> StartAsync()
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Logging.ClearProviders();
            var app = builder.Build();
            var server = new MetadataServer(app);
            app.MapGet("/metadata", () =>
            {
                Interlocked.Increment(ref server.Requests);
                return server.Status == 200 ? Results.Text(server.Body(), "application/samlmetadata+xml") : Results.StatusCode(server.Status);
            });
            app.MapGet("/redirect", () => Results.Redirect("/metadata"));
            await app.StartAsync();
            server.Url = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
            return server;
        }

        public ValueTask DisposeAsync() => app.DisposeAsync();
    }

    private static BridgeFactory SamlMetadataFactory(MetadataServer server, SamlClock clock, CapturingLogs? logs = null, string path = "/metadata",
        Action<BridgeOptions>? configure = null)
        => new(configure: o =>
        {
            o.LoginModes = ["Saml"];
            o.Saml.IdpEntityId = FakeSamlIdp.EntityId;
            o.Saml.IdpMetadataUrl = server.Url + path;
            o.Saml.AutomaticRefreshMinutes = 5;
            o.Saml.MinimumRefreshMinutes = 1;
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            s.AddSingleton<TimeProvider>(clock);
            if (logs is not null)
            {
                s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); });
            }
        });

    [Fact]
    public async Task メタデータからSSOのURLと署名用の証明書を得て通る()
    {
        using var idp = new FakeSamlIdp();
        await using var server = await MetadataServer.StartAsync();
        server.Body = () => idp.MetadataXml(ssoUrl: "http://127.0.0.1:9/from-metadata");
        using var factory = SamlMetadataFactory(server, new SamlClock());
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());
        Assert.StartsWith("http://127.0.0.1:9/from-metadata", begin.IdpRedirect.AbsoluteUri);
        var (_, body) = await SamlPostAsync(browser, idp.Response(begin.Request.Id), begin.Request.RelayState);
        Assert.True(ReachedSamlConsent(body), body);
        // 取得は 1 回だけ（次の要求では取り直さない）。
        await SamlRunAsync(browser, r => idp.Response(r.Id));
        Assert.Equal(1, server.Requests);
    }

    [Fact]
    public async Task 署名鍵が入れ替わった直後はメタデータを取り直して通し取り直しは間隔を制限する()
    {
        using var oldKey = new FakeSamlIdp("Old key");
        using var newKey = new FakeSamlIdp("New key");
        await using var server = await MetadataServer.StartAsync();
        server.Body = () => oldKey.MetadataXml();
        var clock = new SamlClock();
        var logs = new CapturingLogs();
        using var factory = SamlMetadataFactory(server, clock, logs);
        using var browser = factory.Browser();
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => oldKey.Response(r.Id))).Body));
        Assert.Equal(1, server.Requests);

        // IdP が鍵を入れ替えた（メタデータは新しい鍵）。取り直しの間隔（1 分）の内なら、取り直さず拒否する。
        server.Body = () => newKey.MetadataXml();
        Assert.False(ReachedSamlConsent((await SamlRunAsync(browser, r => newKey.Response(r.Id))).Body));
        Assert.Equal(1, server.Requests);
        Assert.Contains("SAML のログインを拒否しました", string.Join("\n", logs.Messages));

        // 間隔を過ぎれば、署名の検証の失敗を契機に 1 回だけ取り直し、新しい鍵で通る。古い鍵の応答は通らなくなる。
        clock.Advance(TimeSpan.FromMinutes(2));
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => newKey.Response(r.Id))).Body));
        Assert.Equal(2, server.Requests);
        Assert.False(ReachedSamlConsent((await SamlRunAsync(browser, r => oldKey.Response(r.Id))).Body));
    }

    [Fact]
    public async Task 偽の署名で取り直しを連打させられず取得に失敗しても直前の内容を使い続ける()
    {
        using var idp = new FakeSamlIdp();
        using var attacker = new FakeSamlIdp("Attacker");
        await using var server = await MetadataServer.StartAsync();
        server.Body = () => idp.MetadataXml();
        var clock = new SamlClock();
        using var factory = SamlMetadataFactory(server, clock);
        using var browser = factory.Browser();
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => idp.Response(r.Id))).Body));
        // 他人の鍵の署名をいくら送っても、取り直しは間隔に 1 回まで。
        for (var i = 0; i < 5; i++)
        {
            Assert.False(ReachedSamlConsent((await SamlRunAsync(browser, r => attacker.Response(r.Id))).Body));
        }

        Assert.Equal(1, server.Requests);

        // 定期の取り直しに失敗しても、直前の内容で本物の応答を通す。
        server.Status = 500;
        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => idp.Response(r.Id))).Body));
        Assert.Equal(2, server.Requests);
    }

    [Fact]
    public async Task メタデータを取得できなければ案内を出し復旧すれば通る()
    {
        using var idp = new FakeSamlIdp();
        await using var server = await MetadataServer.StartAsync();
        server.Status = 503;
        var clock = new SamlClock();
        var logs = new CapturingLogs();
        using var factory = SamlMetadataFactory(server, clock, logs);
        using var browser = factory.Browser();
        using var first = await browser.GetAsync(AuthorizationUrl());
        using var start = await browser.GetAsync(first.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, start.StatusCode);
        Assert.Contains("ログインサービスに接続できません", WebUtility.HtmlDecode(await start.Content.ReadAsStringAsync()));
        Assert.Contains("SAML の IdP のメタデータを取得できません", string.Join("\n", logs.Messages));

        server.Status = 200;
        server.Body = () => idp.MetadataXml();
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => idp.Response(r.Id))).Body));
    }

    [Theory]
    [InlineData("entity")]
    [InlineData("no-key")]
    [InlineData("not-xml")]
    [InlineData("dtd")]
    [InlineData("redirect")]
    public async Task 不正なメタデータやリダイレクトは使わない(string kind)
    {
        using var idp = new FakeSamlIdp();
        await using var server = await MetadataServer.StartAsync();
        server.Body = () => kind switch
        {
            "entity" => idp.MetadataXml(entityId: "https://other.example.test/"),
            "no-key" => idp.MetadataXml(certificates: []),
            "not-xml" => "<html>not metadata",
            "dtd" => "<!DOCTYPE a [<!ENTITY b \"c\">]>" + idp.MetadataXml(),
            _ => idp.MetadataXml()
        };
        using var factory = SamlMetadataFactory(server, new SamlClock(), path: kind == "redirect" ? "/redirect" : "/metadata");
        using var browser = factory.Browser();
        using var first = await browser.GetAsync(AuthorizationUrl());
        using var start = await browser.GetAsync(first.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, start.StatusCode);
        Assert.Contains("ログインサービスに接続できません", WebUtility.HtmlDecode(await start.Content.ReadAsStringAsync()));
        Assert.Empty(start.Headers.TryGetValues("Set-Cookie", out var cookies) ? cookies : []);
    }
}
