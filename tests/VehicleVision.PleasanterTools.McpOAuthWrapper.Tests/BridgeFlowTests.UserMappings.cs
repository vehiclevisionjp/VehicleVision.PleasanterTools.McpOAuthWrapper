using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// IdP の識別子と UserId の対応表（UserMappings。#430）の試験。IdP は試験用の偽の実装。実機は確認していない。
public sealed partial class BridgeFlowTests
{
    private static Action<BridgeOptions> Mapped(params (string Subject, int UserId)[] rows) => o =>
    {
        foreach (var (subject, userId) in rows)
        {
            o.Oidc.UserMappings[subject] = userId;
        }
    };

    [Fact]
    public async Task OIDCの対応表で列と一致しない識別子の利用者がMCPまで届く()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.Subject = "f:realm:external-1";
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, Mapped(("f:realm:external-1", 3)), logs);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.True(result.ReachedConsent, result.Body);
        await OidcMcpAsync(factory, browser, result.Body);
        Assert.Equal(["bob-key"], factory.Upstream.Keys);
        Assert.DoesNotContain("external-1", string.Join("\n", logs.Messages));
    }

    [Theory]
    // 未登録（表にない。列には一致する値でも通さない）、大文字小文字の違い、テナントにいない UserId。
    [InlineData("alice", "other", 1)]
    [InlineData("Subject-A", "subject-a", 1)]
    [InlineData("subject-a", "subject-a", 99)]
    public async Task OIDCの対応表にない識別子とテナントにいない利用者は拒否する(string subject, string key, int userId)
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.Subject = subject;
        using var factory = OidcFactory(idp, Mapped((key, userId)));
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.False(result.ReachedConsent);
        Assert.Contains(OidcFailedMessage, result.Body);
    }

    [Theory]
    [InlineData("TenantId", "2")]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2020-01-01 00:00:00")]
    [InlineData("UserSettings", "{\"DisableApi\":true}")]
    public async Task OIDCの対応表の利用者も他テナント無効ロック期限切れAPI禁止なら拒否する(string column, string value)
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.Subject = "external-1";
        using var factory = OidcFactory(idp, Mapped(("external-1", 1)));
        factory.ChangeUser(column, value);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.False(result.ReachedConsent);
        Assert.Contains(OidcFailedMessage, result.Body);
    }

    [Fact]
    public async Task OIDCの対応表でもクレームが複数の値なら拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["employee"] = new[] { "e1", "e2" };
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, o =>
        {
            o.Oidc.MatchClaim = "employee";
            o.Oidc.UserMappings["e1"] = 1;
            o.Oidc.UserMappings["e2"] = 1;
        }, logs);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.False(result.ReachedConsent);
        Assert.Contains("対応付けの値が複数ある", string.Join("\n", logs.Messages));
    }

    [Theory]
    [InlineData("external-1", true)]
    [InlineData("unknown", false)]
    public async Task SAMLの対応表は登録済みのNameIDだけを通す(string nameId, bool allowed)
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o => o.Saml.UserMappings["external-1"] = 3);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, r => idp.Response(r.Id, nameId));
        Assert.Equal(allowed, ReachedSamlConsent(body));
    }

    [Theory]
    [InlineData("Disabled", "1")]
    [InlineData("TenantId", "2")]
    public async Task SAMLの対応表の利用者も無効や他テナントなら拒否する(string column, string value)
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o => o.Saml.UserMappings["external-1"] = 3);
        factory.ChangeUser(column, value, 3);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, r => idp.Response(r.Id, "external-1"));
        Assert.False(ReachedSamlConsent(body));
    }

    [Fact]
    public async Task 対応表を使うIdPは列の衝突の検査の対象にせず列の照合同士は従来どおり拒否する()
    {
        await using var idpA = await FakeIdp.StartAsync();
        await using var idpB = await FakeIdp.StartAsync();
        var mapped = OidcEntry(idpA, "alpha", "Alpha");
        mapped.Oidc!.UserMappings["x"] = 1;
        using (var factory = MultiFactory([mapped, OidcEntry(idpB, "beta", "Beta")]))
        {
            factory.Browser().Dispose();
        }

        Assert.Contains("ValuePrefix", StartupError(() => MultiFactory([OidcEntry(idpA, "alpha", "Alpha"), OidcEntry(idpB, "beta", "Beta")])));
    }

    [Theory]
    [InlineData("column")]
    [InlineData("case")]
    [InlineData("prefix")]
    [InlineData("shared")]
    [InlineData("userid")]
    [InlineData("key")]
    public async Task 対応表と列の照合の併用と不正な値は起動を拒否する(string fault)
    {
        await using var idp = await FakeIdp.StartAsync();
        var message = StartupError(() => OidcFactory(idp, o =>
        {
            o.Oidc.UserMappings["secret-subject"] = 1;
            switch (fault)
            {
                case "column": o.Oidc.Match.Column = "ScimExternalId"; break;
                case "case": o.Oidc.Match.CaseInsensitive = true; break;
                case "prefix": o.Oidc.Match.ValuePrefix = "a-"; break;
                case "shared": o.Oidc.Match.AllowSharedColumn = true; break;
                case "userid": o.Oidc.UserMappings["secret-subject"] = 0; break;
                case "key": o.Oidc.UserMappings[" padded "] = 1; break;
            }
        }));
        Assert.Contains("UserMappings", message);
        Assert.DoesNotContain("secret-subject", message);
    }

    [Fact]
    public void 対応表は構成の生の値から読みコロンを含む識別子を保ち型の誤りは値を出さずに弾く()
    {
        static IConfiguration Config(params (string Key, string Value)[] items)
            => new ConfigurationBuilder().AddInMemoryCollection(items.ToDictionary(i => i.Key, i => (string?)i.Value)).Build();
        var options = BridgeOptionsLoader.Load(Config(("Oidc:UserMappings:f:realm:user", "5"), ("Oidc:UserMappings:Abc", "6"),
            ("IdentityProviders:0:Id", "a"), ("IdentityProviders:0:Saml:UserMappings:urn:x:y", "7")));
        Assert.Equal(5, options.Oidc.UserMappings["f:realm:user"]);
        Assert.Equal(6, options.Oidc.UserMappings["Abc"]);
        Assert.False(options.Oidc.UserMappings.ContainsKey("abc"));
        Assert.Equal(7, options.IdentityProviders[0].Saml!.UserMappings["urn:x:y"]);
        foreach (var (key, value) in new[] { ("Oidc:UserMappings", "secret-value"), ("Oidc:UserMappings:a", "secret-value"), ("Saml:UserMappings:a", "-1") })
        {
            var ex = Assert.Throws<InvalidOperationException>(() => BridgeOptionsLoader.Load(Config((key, value))));
            Assert.DoesNotContain("secret-value", ex.Message);
        }
    }
}
