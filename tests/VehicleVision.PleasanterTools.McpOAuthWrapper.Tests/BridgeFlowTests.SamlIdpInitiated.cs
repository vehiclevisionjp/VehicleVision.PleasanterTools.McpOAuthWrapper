using System.Net;
using System.Text;
using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// IdP 起点の SAML の応答（InResponseTo なし）への案内ページ（#465）。
public sealed partial class BridgeFlowTests
{
    private const string SamlGuideTitle = "MCP クライアントから接続を始めてください";

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task IdP起点の応答は有効にすると署名の成否によらず案内だけを返し何も作らない(bool sign, bool withRelayState)
    {
        using var idp = new FakeSamlIdp();
        var logs = new CapturingLogs();
        using var factory = SamlFactory(idp, o => o.Saml.ShowGuideForUnsolicitedResponse = true, logs);
        using var browser = factory.Browser();
        var fields = new Dictionary<string, string> { ["SAMLResponse"] = idp.Response("", nameId: "secret-person", sign: sign) };
        if (withRelayState)
        {
            fields["RelayState"] = "https://evil.example.invalid/next";
        }

        using var content = new FormUrlEncodedContent(fields);
        using var response = await browser.PostAsync("/account/saml/acs", content);
        var body = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType!.MediaType);
        Assert.Contains(SamlGuideTitle, body);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Null(response.Headers.Location);
        Assert.DoesNotContain("secret-person", body);
        Assert.DoesNotContain("evil.example", body);
        Assert.DoesNotContain("<form", body);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("saml_idp_initiated", logText);
        Assert.DoesNotContain("secret-person", logText);
        Assert.DoesNotContain("SAML のログインを確認しました", logText);
    }

    [Fact]
    public async Task IdP起点の応答は進行中の開始のCookieを消さず本来のログインは続けられる()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o => o.Saml.ShowGuideForUnsolicitedResponse = true);
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());

        var unsolicited = await SamlPostAsync(browser, idp.Response(""), begin.Request.RelayState);
        Assert.Contains(SamlGuideTitle, unsolicited.Body);
        Assert.False(unsolicited.Acs.Headers.Contains("Set-Cookie"));

        var (_, body) = await SamlPostAsync(browser, idp.Response(begin.Request.Id), begin.Request.RelayState);
        Assert.True(ReachedSamlConsent(body), body);
    }

    [Fact]
    public async Task IdP起点の応答は既定では従来どおり拒否する()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        using var browser = factory.Browser();
        var (acs, body) = await SamlPostAsync(browser, idp.Response(""), "x");
        Assert.Equal(HttpStatusCode.BadRequest, acs.StatusCode);
        Assert.DoesNotContain(SamlGuideTitle, body);
    }

    [Fact]
    public async Task 案内を有効にしてもSP起点の拒否と壊れた入力の扱いは変わらない()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o => o.Saml.ShowGuideForUnsolicitedResponse = true);
        using var browser = factory.Browser();
        // InResponseTo のある応答（開始していない）と、XML でない入力は、案内にしない。
        foreach (var value in new[] { idp.Response("_other"), "x", Convert.ToBase64String(Encoding.UTF8.GetBytes("<a/>")) })
        {
            var (acs, body) = await SamlPostAsync(browser, value, "x");
            Assert.Equal(HttpStatusCode.BadRequest, acs.StatusCode);
            Assert.DoesNotContain(SamlGuideTitle, body);
        }

        using var huge = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = new string('A', 400_000) });
        Assert.NotEqual(HttpStatusCode.OK, (await browser.PostAsync("/account/saml/acs", huge)).StatusCode);
    }

    [Theory]
    [InlineData("""<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"/>""", true)]
    [InlineData("""<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_a"/>""", false)]
    [InlineData("""<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo=""/>""", false)]
    [InlineData("""<p:LogoutResponse xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"/>""", false)]
    [InlineData("""<!DOCTYPE r><Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/>""", false)]
    public void 要求の無い応答の判定はルートのInResponseToの有無だけを見る(string xml, bool expected)
        => Assert.Equal(expected, SamlRules.IsUnsolicitedResponse(Convert.ToBase64String(Encoding.UTF8.GetBytes(xml))));

    [Fact]
    public void 案内ページの設定はtrueかfalse以外を拒否する()
    {
        static void Run(string value) => SamlConfigCheck.Validate(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Saml:ShowGuideForUnsolicitedResponse"] = value }).Build());
        Run("true");
        Assert.Throws<InvalidOperationException>(() => Run("yes"));
    }
}
