using System.Net;
using System.Text;
using System.Text.Json;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Schemas;
using Microsoft.AspNetCore.WebUtilities;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// IdP 起点の SLO（#464）の試験。IdP は試験用の偽の実装。実在の IdP では確認していない。
public sealed partial class BridgeFlowTests
{
    private const string SloUrl = "http://localhost/account/saml/slo";
    private const string IdpSloUrl = "http://127.0.0.1:9/slo";

    private static Action<BridgeOptions> Slo(SpKey key, Action<BridgeOptions>? more = null) => o =>
    {
        o.Saml.SingleLogout = true;
        o.Saml.SingleLogoutUrl = IdpSloUrl;
        o.Saml.SigningCertificatePath = key.Path;
        o.Saml.SigningCertificatePassword = SpKeyPassword;
        more?.Invoke(o);
    };

    private static Saml2LogoutRequest LogoutRequest(FakeSamlIdp idp, string nameId, string destination = SloUrl, FakeSamlIdp? signer = null,
        bool sign = true)
    {
        var configuration = new Saml2Configuration
        {
            Issuer = FakeSamlIdp.EntityId, SigningCertificate = sign ? (signer ?? idp).Certificate : null,
            SingleLogoutDestination = new Uri(destination)
        };
        return new Saml2LogoutRequest(configuration) { NameId = new Microsoft.IdentityModel.Tokens.Saml2.Saml2NameIdentifier(nameId) };
    }

    private static Uri LogoutRedirect(Saml2LogoutRequest request)
    {
        var binding = new Saml2RedirectBinding { RelayState = "logout-state" };
        binding.Bind(request);
        return new Uri(SloUrl + binding.RedirectLocation.Query);
    }

    private static async Task<(string Access, string Refresh)> SamlTokensAsync(BridgeFactory factory, FakeSamlIdp idp, HttpClient browser)
    {
        var (_, body) = await SamlRunAsync(browser, r => idp.Response(r.Id));
        var payload = JsonDocument.Parse(await OidcMcpAsync(factory, browser, body)).RootElement;
        return (payload.GetProperty("access_token").GetString()!, payload.GetProperty("refresh_token").GetString()!);
    }

    private static async Task<HttpStatusCode> McpStatusAsync(HttpClient browser, string access)
    {
        using var response = await browser.SendAsync(McpRequest(access));
        return response.StatusCode;
    }

    private static async Task<HttpStatusCode> RefreshStatusAsync(HttpClient browser, string refresh)
    {
        using var response = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = refresh
        }));
        return response.StatusCode;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SAMLのSLOで利用者のトークンを失効させ署名した応答を返す(bool post)
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using var factory = SamlFactory(idp, Slo(key));
        using var browser = factory.Browser();
        var (access, refresh) = await SamlTokensAsync(factory, idp, browser);

        HttpResponseMessage response;
        if (post)
        {
            var binding = new Saml2PostBinding();
            binding.Bind(LogoutRequest(idp, "alice"));
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["SAMLRequest"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(binding.XmlDocument.OuterXml)), ["RelayState"] = "logout-state"
            });
            response = await browser.PostAsync("/account/saml/slo", content);
        }
        else
        {
            response = await browser.GetAsync(LogoutRedirect(LogoutRequest(idp, "alice")).PathAndQuery);
        }

        using (response)
        {
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.StartsWith(IdpSloUrl + "?SAMLResponse=", response.Headers.Location!.OriginalString);
            var query = QueryHelpers.ParseQuery(response.Headers.Location.Query);
            Assert.Equal("logout-state", query["RelayState"].ToString());
            Assert.True(query.ContainsKey("Signature"));
        }

        Assert.Equal(HttpStatusCode.Unauthorized, await McpStatusAsync(browser, access));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshStatusAsync(browser, refresh));
    }

    [Theory]
    [InlineData("unsigned")]
    [InlineData("signer")]
    [InlineData("destination")]
    [InlineData("tampered")]
    [InlineData("stale")]
    public async Task SAMLのSLOで確かめられない要求は拒否しトークンを残す(string kind)
    {
        using var idp = new FakeSamlIdp();
        using var other = new FakeSamlIdp("Other IdP");
        using var key = new SpKey();
        using var factory = SamlFactory(idp, Slo(key));
        using var browser = factory.Browser();
        var (access, _) = await SamlTokensAsync(factory, idp, browser);
        var request = LogoutRequest(idp, "alice", kind == "destination" ? "http://localhost/elsewhere" : SloUrl,
            kind == "signer" ? other : null, kind != "unsigned");
        if (kind == "stale")
        {
            typeof(Saml2Request).GetProperty(nameof(Saml2Request.IssueInstant))!.SetValue(request, DateTimeOffset.UtcNow.AddMinutes(-30));
        }

        var location = LogoutRedirect(request).PathAndQuery;
        if (kind == "tampered")
        {
            location = location.Replace("RelayState=logout-state", "RelayState=other", StringComparison.Ordinal);
        }

        using var response = await browser.GetAsync(location);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, await McpStatusAsync(browser, access));
    }

    [Theory]
    [InlineData("unsigned")]
    [InlineData("signer")]
    [InlineData("tampered")]
    public async Task SAMLのSLOはPOSTでも署名を確かめる(string kind)
    {
        using var idp = new FakeSamlIdp();
        using var other = new FakeSamlIdp("Other IdP");
        using var key = new SpKey();
        using var factory = SamlFactory(idp, Slo(key));
        using var browser = factory.Browser();
        var (access, _) = await SamlTokensAsync(factory, idp, browser);
        var binding = new Saml2PostBinding();
        binding.Bind(LogoutRequest(idp, kind == "tampered" ? "nobody" : "alice", signer: kind == "signer" ? other : null, sign: kind != "unsigned"));
        var xml = binding.XmlDocument.OuterXml;
        if (kind == "tampered")
        {
            xml = xml.Replace(">nobody<", ">alice<", StringComparison.Ordinal);
        }

        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["SAMLRequest"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(xml))
        });
        using var response = await browser.PostAsync("/account/saml/slo", content);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, await McpStatusAsync(browser, access));
    }

    [Fact]
    public async Task SAMLのSLOは同じ要求を2回受けず知らない利用者は失敗の応答を返す()
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using var factory = SamlFactory(idp, Slo(key));
        using var browser = factory.Browser();
        var (access, _) = await SamlTokensAsync(factory, idp, browser);
        var unknown = LogoutRedirect(LogoutRequest(idp, "nobody")).PathAndQuery;
        using (var response = await browser.GetAsync(unknown))
        {
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        }

        using (var replay = await browser.GetAsync(unknown))
        {
            Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, await McpStatusAsync(browser, access));
    }

    [Fact]
    public async Task SAMLのSLOは無効なら受け口がなくメタデータにも載せない()
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using (var off = SamlFactory(idp))
        using (var browser = off.Browser())
        {
            using var response = await browser.GetAsync(LogoutRedirect(LogoutRequest(idp, "alice")).PathAndQuery);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.DoesNotContain("SingleLogoutService", await browser.GetStringAsync("/account/saml/metadata"));
        }

        using var on = SamlFactory(idp, Slo(key));
        using var onBrowser = on.Browser();
        var metadata = await onBrowser.GetStringAsync("/account/saml/metadata");
        Assert.Contains("SingleLogoutService", metadata);
        Assert.Contains(SloUrl, metadata);
        Assert.Contains("AuthnRequestsSigned=\"false\"", metadata);
        // 署名用の鍵が SLO 用だけのときは、AuthnRequest に署名しない。
        var begin = await SamlBeginAsync(onBrowser, AuthorizationUrl());
        Assert.DoesNotContain("Signature=", begin.IdpRedirect.Query);
    }

    [Theory]
    [InlineData("nokey")]
    [InlineData("nourl")]
    [InlineData("attribute")]
    [InlineData("unused-url")]
    public void SAMLのSLOの設定の誤りは起動時に拒否する(string kind)
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        Assert.ThrowsAny<Exception>(() =>
        {
            using var factory = SamlFactory(idp, Slo(key, o =>
            {
                if (kind == "nokey")
                {
                    o.Saml.SigningCertificatePath = "";
                }
                else if (kind == "nourl")
                {
                    o.Saml.SingleLogoutUrl = "";
                }
                else if (kind == "attribute")
                {
                    o.Saml.MatchAttribute = "mail";
                }
                else
                {
                    o.Saml.SingleLogout = false;
                }
            }));
            using var browser = factory.Browser();
        });
    }

    [Fact]
    public void SAMLのメタデータからSLOの応答の送り先を読む()
    {
        const string metadata = """
            <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:idp"><IDPSSODescriptor>
            <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/slo" ResponseLocation="https://idp.example/slo-response"/>
            </IDPSSODescriptor></EntityDescriptor>
            """;
        Assert.Equal("https://idp.example/slo-response", SamlRules.ParseSingleLogoutUrl(metadata, "urn:idp"));
        Assert.Null(SamlRules.ParseSingleLogoutUrl(metadata, "urn:other"));
    }
}
