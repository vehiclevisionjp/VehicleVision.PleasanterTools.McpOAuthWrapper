using System.Net;
using Xunit;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// IdP 連携の完了の票を、応答を受けたブラウザーに結ぶ（#330）試験。票の URL だけを別のブラウザーで開いても完了できない。
public sealed partial class BridgeFlowTests
{
    private static string BindCookie(HttpResponseMessage response)
        => response.Headers.GetValues("Set-Cookie").First(c => c.Contains("McpBridge.Bind.", StringComparison.Ordinal));

    private static async Task<bool> CompleteReachesConsentAsync(HttpClient browser, Uri completeUrl)
    {
        using var response = await browser.GetAsync(completeUrl);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync()).Contains("name=\"ticket\"");
    }

    // 認可要求 → 開始 → IdP の応答 → ラッパーのコールバックの応答（完了の URL と結びの Cookie を持つ）まで。
    private static async Task<HttpResponseMessage> OidcCallbackAsync(HttpClient browser)
    {
        using var first = await browser.GetAsync(AuthorizationUrl());
        using var start = await browser.GetAsync(first.Headers.Location);
        using var idpHttp = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        using var fromIdp = await idpHttp.GetAsync(start.Headers.Location);
        return await browser.GetAsync(fromIdp.Headers.Location);
    }

    [Fact]
    public async Task OIDCの完了の票は応答を受けたブラウザーだけが使え拒否では使い捨ての印を消費しない()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        using var owner = factory.Browser();
        using var callback = await OidcCallbackAsync(owner);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        var completeUrl = callback.Headers.Location!;
        var cookie = BindCookie(callback);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/account/oidc/complete", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ticket=", cookie);

        // Cookie なしの別のクライアント、別の流れの Cookie を持つ別のブラウザーは拒否される。
        using var thief = factory.Browser();
        Assert.False(await CompleteReachesConsentAsync(thief, completeUrl));
        using var other = factory.Browser();
        using var otherCallback = await OidcCallbackAsync(other);
        Assert.Equal(HttpStatusCode.Redirect, otherCallback.StatusCode);
        Assert.False(await CompleteReachesConsentAsync(other, completeUrl));

        // 拒否で票を消費しないので、本人はその後に完了でき、完了後は Cookie が消える。
        using var done = await owner.GetAsync(completeUrl);
        Assert.Contains("name=\"ticket\"", WebUtility.HtmlDecode(await done.Content.ReadAsStringAsync()));
        Assert.Contains(BindCookie(done).Split('=')[0] + "=;", BindCookie(done), StringComparison.Ordinal);
        Assert.False(await CompleteReachesConsentAsync(owner, completeUrl));
    }

    [Fact]
    public async Task 追加のIdPのOIDCでも完了の票は応答を受けたブラウザーに結ばれる()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.Subject = "alice";
        using var factory = MultiFactory([OidcEntry(idp, "alpha", "Alpha Corp")]);
        using var owner = factory.Browser();
        using var callback = await OidcCallbackAsync(owner);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        var completeUrl = callback.Headers.Location!;
        using var thief = factory.Browser();
        Assert.False(await CompleteReachesConsentAsync(thief, completeUrl));
        Assert.True(await CompleteReachesConsentAsync(owner, completeUrl));
    }

    [Fact]
    public async Task SAMLの完了の票は応答を受けたブラウザーだけが使えサブパスでもCookieのPathが完了の受け口になる()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, issuer: "http://localhost/wrapper/", subPath: true);
        using var owner = factory.Browser();
        var begin = await SamlBeginAsync(owner, SubAuthorizationUrl());
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["SAMLResponse"] = idp.Response(begin.Request.Id, audience: "http://localhost/wrapper/account/saml/metadata", destination: "http://localhost/wrapper/account/saml/acs",
                configure: r => r.Saml2SecurityToken.Assertion.Subject.SubjectConfirmations.Single().SubjectConfirmationData.Recipient = new Uri("http://localhost/wrapper/account/saml/acs")),
            ["RelayState"] = begin.Request.RelayState
        });
        using var acs = await owner.PostAsync("/wrapper/account/saml/acs", content);
        Assert.Equal(HttpStatusCode.SeeOther, acs.StatusCode);
        var completeUrl = acs.Headers.Location!;
        var cookie = BindCookie(acs);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/wrapper/account/saml/complete", cookie, StringComparison.OrdinalIgnoreCase);

        using var thief = factory.Browser();
        Assert.False(await CompleteReachesConsentAsync(thief, completeUrl));
        using var done = await owner.GetAsync(completeUrl);
        Assert.Contains("name=\"ticket\"", WebUtility.HtmlDecode(await done.Content.ReadAsStringAsync()));
        Assert.Contains(BindCookie(done).Split('=')[0] + "=;", BindCookie(done), StringComparison.Ordinal);
    }

    [Fact]
    public async Task SAMLで別の流れのCookieを持つブラウザーでも拒否され本人はその後に完了できる()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        using var owner = factory.Browser();
        var begin = await SamlBeginAsync(owner, AuthorizationUrl());
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["SAMLResponse"] = idp.Response(begin.Request.Id), ["RelayState"] = begin.Request.RelayState
        });
        using var post = await owner.PostAsync("/account/saml/acs", content);
        var completeUrl = post.Headers.Location!;
        using var other = factory.Browser();
        var otherBegin = await SamlBeginAsync(other, AuthorizationUrl());
        using var otherContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["SAMLResponse"] = idp.Response(otherBegin.Request.Id), ["RelayState"] = otherBegin.Request.RelayState
        });
        using var otherPost = await other.PostAsync("/account/saml/acs", otherContent);
        Assert.Equal(HttpStatusCode.SeeOther, otherPost.StatusCode);
        Assert.False(await CompleteReachesConsentAsync(other, completeUrl));
        Assert.True(await CompleteReachesConsentAsync(owner, completeUrl));
    }
}
