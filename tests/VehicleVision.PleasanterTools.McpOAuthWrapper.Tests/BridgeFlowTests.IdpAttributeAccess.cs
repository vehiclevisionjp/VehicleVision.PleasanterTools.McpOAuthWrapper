using System.Security.Claims;
using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// IdP の属性（OIDC の ID トークンのクレーム・SAML のアサーションの属性）による許可・拒否（#242）の試験。
// IdP は試験用の偽の実装（FakeIdp・FakeSamlIdp）で、実機の IdP は確認していない。LDAP の属性は範囲外。
public sealed partial class BridgeFlowTests
{
    private static IdpAttributeRule ValueRule(string attribute, params string[] values) => new() { Attribute = attribute, Values = [.. values] };

    private static IdpAttributeRule DomainRule(string? attribute, params string[] domains) => new() { Attribute = attribute ?? "", EmailDomains = [.. domains] };

    private sealed record AttributeOutcome(bool Reached, string Body, string Logs);

    private static async Task<AttributeOutcome> OidcAttributeAsync(FakeIdp idp, Action<IdpAttributeAccessOptions> rules, Action<BridgeOptions>? more = null)
    {
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, o => { rules(o.Oidc.AttributeAccess); more?.Invoke(o); }, logs);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        return new AttributeOutcome(result.ReachedConsent, result.Body, string.Join("\n", logs.Messages));
    }

    private static async Task<AttributeOutcome> SamlAttributeAsync(FakeSamlIdp idp, Action<IdpAttributeAccessOptions> rules, IEnumerable<Claim>? claims,
        Action<BridgeOptions>? more = null)
    {
        var logs = new CapturingLogs();
        using var factory = SamlFactory(idp, o => { rules(o.Saml.AttributeAccess); more?.Invoke(o); }, logs);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, r => idp.Response(r.Id, extraClaims: claims));
        return new AttributeOutcome(ReachedSamlConsent(body), body, string.Join("\n", logs.Messages));
    }

    [Fact]
    public async Task OIDCの属性の拒否に一致すれば拒否し一致しなければ通る()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["dept"] = "sales";
        var denied = await OidcAttributeAsync(idp, a => a.Deny = [ValueRule("dept", "sales")]);
        Assert.False(denied.Reached);
        Assert.Contains(OidcFailedMessage, denied.Body);
        Assert.Contains("idp_attribute_denied", denied.Logs);
        Assert.True((await OidcAttributeAsync(idp, a => a.Deny = [ValueRule("dept", "hr")])).Reached);
    }

    [Fact]
    public async Task OIDCの属性の許可は一致する人だけ通し一致しなければ拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["dept"] = "sales";
        Assert.True((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "hr", "sales")])).Reached);
        var notAllowed = await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "hr")]);
        Assert.False(notAllowed.Reached);
        Assert.Contains("idp_attribute_not_allowed", notAllowed.Logs);
        // 許可は規則のどれか 1 つに当てはまればよい（属性が違っても）。
        Assert.True((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "hr"), ValueRule("role", "x"), ValueRule("dept2", "y")])).Reached is false);
        idp.ExtraClaims["role"] = "x";
        Assert.True((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "hr"), ValueRule("role", "x")])).Reached);
    }

    [Fact]
    public async Task OIDCで拒否が許可に勝つ()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["dept"] = "sales";
        idp.ExtraClaims["role"] = "contractor";
        var result = await OidcAttributeAsync(idp, a =>
        {
            a.Allow = [ValueRule("dept", "sales")];
            a.Deny = [ValueRule("role", "contractor")];
        });
        Assert.False(result.Reached);
        Assert.Contains("idp_attribute_denied", result.Logs);
    }

    [Fact]
    public async Task OIDCで属性がなければ拒否には当てはまらず許可があれば拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        Assert.True((await OidcAttributeAsync(idp, a => a.Deny = [ValueRule("dept", "sales")])).Reached);
        var result = await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "sales")]);
        Assert.False(result.Reached);
        Assert.Contains("idp_attribute_not_allowed", result.Logs);
    }

    [Fact]
    public async Task OIDCで配列のクレームも文字列のクレームもどれか1つの一致で扱い既定は大文字小文字を区別する()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["groups"] = new[] { "staff", "Engineering", "oncall" };
        Assert.True((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("groups", "Engineering")])).Reached);
        Assert.False((await OidcAttributeAsync(idp, a => a.Deny = [ValueRule("groups", "oncall")])).Reached);
        // 大文字小文字は区別する（既定）。区別しない指定は規則ごと。
        Assert.False((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("groups", "engineering")])).Reached);
        Assert.True((await OidcAttributeAsync(idp, a => a.Allow = [new IdpAttributeRule { Attribute = "groups", Values = ["engineering"], CaseInsensitive = true }])).Reached);
        // 一部だけ一致する値（接頭辞・部分文字列）は一致にならない。
        Assert.False((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("groups", "Eng", "staff-all")])).Reached);
        idp.ExtraClaims["groups"] = "staff";
        Assert.True((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("groups", "staff")])).Reached);
        Assert.False((await OidcAttributeAsync(idp, a => a.Deny = [ValueRule("groups", "staff")])).Reached);
    }

    [Fact]
    public async Task OIDCのメールのドメインは完全一致で紛らわしいドメインを通さない()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["email_verified"] = true;
        void Email(string value) => idp.ExtraClaims["email"] = value;
        Task<bool> Allowed() => OidcAttributeAsync(idp, a => a.Allow = [DomainRule(null, "example.com")]).ContinueWith(t => t.Result.Reached);
        Email("alice@example.com");
        Assert.True(await Allowed());
        Email("alice@EXAMPLE.com");
        Assert.True(await Allowed());
        foreach (var lookalike in new[] { "alice@evil-example.com", "alice@example.com.evil.test", "alice@sub.example.com", "alice@xexample.com",
            "alice@example.com@evil.test", "alice@evil.test@example.com", "example.com", "@example.com", "alice@", "alice@example.com ", "" })
        {
            Email(lookalike);
            Assert.False(await Allowed(), lookalike);
        }

        // 拒否のドメインも同じ照合（接尾辞では当てはまらない）。
        Email("alice@evil-example.com");
        Assert.True((await OidcAttributeAsync(idp, a => a.Deny = [DomainRule("email", "example.com")])).Reached);
        Email("alice@example.com");
        Assert.False((await OidcAttributeAsync(idp, a => a.Deny = [DomainRule("email", "example.com")])).Reached);
    }

    [Fact]
    public async Task OIDCのメールは許可には確認済みの値だけを使い拒否には未確認の値も使う()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["email"] = "alice@example.com";
        // 確認済みの印がない・偽のメールは、許可の規則に当てはまらない（拒否）。
        Assert.False((await OidcAttributeAsync(idp, a => a.Allow = [DomainRule(null, "example.com")])).Reached);
        idp.ExtraClaims["email_verified"] = false;
        Assert.False((await OidcAttributeAsync(idp, a => a.Allow = [DomainRule(null, "example.com")])).Reached);
        Assert.False((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("email", "alice@example.com")])).Reached);
        // 拒否の規則は、未確認のメールにも当てはまる（メールが未確認であることで、拒否をすり抜けさせない）。
        Assert.False((await OidcAttributeAsync(idp, a => a.Deny = [DomainRule(null, "example.com")])).Reached);
        Assert.True((await OidcAttributeAsync(idp, a => a.Deny = [DomainRule(null, "other.example")])).Reached);
        idp.ExtraClaims["email_verified"] = true;
        Assert.True((await OidcAttributeAsync(idp, a => a.Allow = [DomainRule(null, "example.com")])).Reached);
        Assert.False((await OidcAttributeAsync(idp, a => a.Deny = [DomainRule(null, "example.com")])).Reached);
    }

    [Fact]
    public async Task OIDCの規則がなければ属性は見ず現状と同じ()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["dept"] = "sales";
        Assert.True((await OidcAttributeAsync(idp, _ => { })).Reached);
        // 空の一覧（設定上の既定）も規則なし。
        Assert.True((await OidcAttributeAsync(idp, a => { a.Allow = []; a.Deny = []; })).Reached);
    }

    [Fact]
    public async Task 属性で許可されてもIDの規則で拒否なら拒否しIDで許可でも属性で拒否なら拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["dept"] = "sales";
        var idDenied = await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "sales")], o => o.ConnectionAccess.Deny.UserIds = [1]);
        Assert.False(idDenied.Reached);
        Assert.Contains(DeniedMessage, idDenied.Body);
        var attributeDenied = await OidcAttributeAsync(idp, a => a.Deny = [ValueRule("dept", "sales")], o => o.ConnectionAccess.Allow.UserIds = [1]);
        Assert.False(attributeDenied.Reached);
        Assert.DoesNotContain(DeniedMessage, attributeDenied.Body);
        Assert.True((await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "sales")], o => o.ConnectionAccess.Allow.UserIds = [1])).Reached);
    }

    [Fact]
    public async Task 拒否のログと画面とトークンに属性の名前や値や規則の情報を残さない()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["x-team-claim"] = "secret-team-value";
        var result = await OidcAttributeAsync(idp, a => a.Deny = [ValueRule("x-team-claim", "secret-team-value")]);
        Assert.False(result.Reached);
        Assert.Contains("ID oidc", result.Logs);
        foreach (var secret in new[] { "x-team-claim", "secret-team-value", "Deny[0]" })
        {
            Assert.DoesNotContain(secret, result.Logs);
            Assert.DoesNotContain(secret, result.Body);
        }

        // 許可に当てはまらない場合も同じ。
        var notAllowed = await OidcAttributeAsync(idp, a => a.Allow = [ValueRule("x-team-claim", "another-value")]);
        Assert.False(notAllowed.Reached);
        foreach (var secret in new[] { "x-team-claim", "secret-team-value", "another-value" })
        {
            Assert.DoesNotContain(secret, notAllowed.Logs);
            Assert.DoesNotContain(secret, notAllowed.Body);
        }
    }

    [Fact]
    public async Task SAMLの属性の拒否と許可と許可に一致しないと属性がない場合()
    {
        using var idp = new FakeSamlIdp();
        Claim[] dept = [new Claim("dept", "sales")];
        var denied = await SamlAttributeAsync(idp, a => a.Deny = [ValueRule("dept", "sales")], dept);
        Assert.False(denied.Reached);
        Assert.Contains(SamlFailedMessage, denied.Body);
        Assert.Contains("idp_attribute_denied", denied.Logs);
        Assert.True((await SamlAttributeAsync(idp, a => a.Deny = [ValueRule("dept", "hr")], dept)).Reached);
        Assert.True((await SamlAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "sales")], dept)).Reached);
        var notAllowed = await SamlAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "hr")], dept);
        Assert.False(notAllowed.Reached);
        Assert.Contains("idp_attribute_not_allowed", notAllowed.Logs);
        // 属性がない: 拒否には当てはまらず、許可があれば拒否する。
        Assert.True((await SamlAttributeAsync(idp, a => a.Deny = [ValueRule("dept", "sales")], null)).Reached);
        Assert.False((await SamlAttributeAsync(idp, a => a.Allow = [ValueRule("dept", "sales")], null)).Reached);
        // 拒否が許可に勝つ。
        Assert.False((await SamlAttributeAsync(idp, a =>
        {
            a.Allow = [ValueRule("dept", "sales")];
            a.Deny = [ValueRule("dept", "sales")];
        }, dept)).Reached);
    }

    [Fact]
    public async Task SAMLの複数の値の属性はどれか1つの一致で扱いDNは完全一致で比べる()
    {
        using var idp = new FakeSamlIdp();
        Claim[] groups = [new("memberOf", "CN=Staff,OU=Groups,DC=example,DC=com"), new("memberOf", "CN=Dev,OU=Groups,DC=example,DC=com")];
        Assert.True((await SamlAttributeAsync(idp, a => a.Allow = [ValueRule("memberOf", "CN=Dev,OU=Groups,DC=example,DC=com")], groups)).Reached);
        Assert.False((await SamlAttributeAsync(idp, a => a.Deny = [ValueRule("memberOf", "CN=Staff,OU=Groups,DC=example,DC=com")], groups)).Reached);
        // DN の表記の揺れ（大文字小文字・空白）は正規化しない。完全一致だけで、区別しない指定は規則ごと。
        Assert.False((await SamlAttributeAsync(idp, a => a.Allow = [ValueRule("memberOf", "cn=dev,ou=groups,dc=example,dc=com")], groups)).Reached);
        Assert.False((await SamlAttributeAsync(idp, a => a.Allow = [ValueRule("memberOf", "CN=Dev, OU=Groups, DC=example, DC=com")], groups)).Reached);
        Assert.True((await SamlAttributeAsync(idp, a => a.Allow = [new IdpAttributeRule { Attribute = "memberOf", Values = ["cn=dev,ou=groups,dc=example,dc=com"], CaseInsensitive = true }], groups)).Reached);
        // 値の一部（RDN だけ）は一致にならない。
        Assert.False((await SamlAttributeAsync(idp, a => a.Allow = [ValueRule("memberOf", "CN=Dev")], groups)).Reached);
    }

    [Fact]
    public async Task SAMLのメールのドメインは完全一致で紛らわしいドメインを通さない()
    {
        using var idp = new FakeSamlIdp();
        Task<bool> Allowed(string mail) => SamlAttributeAsync(idp, a => a.Allow = [DomainRule("mail", "example.com")], [new Claim("mail", mail)]).ContinueWith(t => t.Result.Reached);
        Assert.True(await Allowed("alice@example.com"));
        Assert.True(await Allowed("alice@Example.COM"));
        foreach (var lookalike in new[] { "alice@evil-example.com", "alice@example.com.evil.test", "alice@sub.example.com", "alice@example.com@evil.test" })
        {
            Assert.False(await Allowed(lookalike), lookalike);
        }

        Assert.True((await SamlAttributeAsync(idp, a => a.Deny = [DomainRule("mail", "example.com")], [new Claim("mail", "alice@evil-example.com")])).Reached);
        Assert.False((await SamlAttributeAsync(idp, a => a.Deny = [DomainRule("mail", "example.com")], [new Claim("mail", "alice@example.com")])).Reached);
    }

    [Fact]
    public async Task SAMLでIDの規則と組み合わせ値と名前をログに残さない()
    {
        using var idp = new FakeSamlIdp();
        Claim[] team = [new("x-team-claim", "secret-team-value")];
        var idDenied = await SamlAttributeAsync(idp, a => a.Allow = [ValueRule("x-team-claim", "secret-team-value")], team, o => o.ConnectionAccess.Deny.UserIds = [1]);
        Assert.False(idDenied.Reached);
        Assert.Contains(DeniedMessage, idDenied.Body);
        var denied = await SamlAttributeAsync(idp, a => a.Deny = [ValueRule("x-team-claim", "secret-team-value")], team);
        Assert.False(denied.Reached);
        foreach (var secret in new[] { "x-team-claim", "secret-team-value", "Deny[0]" })
        {
            Assert.DoesNotContain(secret, denied.Logs);
            Assert.DoesNotContain(secret, denied.Body);
        }

        Assert.True((await SamlAttributeAsync(idp, _ => { }, team)).Reached);
    }

    [Fact]
    public async Task 複数のIdPで規則は混ざらずそのIdPの応答だけに当たる()
    {
        await using var idpA = await FakeIdp.StartAsync();
        await using var idpB = await FakeIdp.StartAsync();
        using var saml = new FakeSamlIdp();
        idpA.Subject = "alice";
        idpB.Subject = "bob";
        idpA.ExtraClaims["dept"] = "sales";
        idpB.ExtraClaims["dept"] = "sales";
        var a = OidcEntry(idpA, "alpha", "Alpha", "a-");
        a.Oidc!.AttributeAccess.Deny = [ValueRule("dept", "sales")];
        var b = OidcEntry(idpB, "beta", "Beta", "b-");
        var s = SamlEntry(saml, "gamma", "Gamma", "g-");
        s.Saml!.AttributeAccess.Allow = [ValueRule("dept", "hr")];
        using var factory = MultiFactory([a, b, s]);
        factory.ChangeUser("LoginId", "a-alice", 1);
        factory.ChangeUser("LoginId", "b-bob", 3);
        using var browser = factory.Browser();
        var screen = await IdpScreenAsync(browser);
        // A は拒否の規則に当てはまる。B は同じ属性でも A の規則を当てられず、通る。
        Assert.DoesNotContain("name=\"ticket\"", await CallbackBodyAsync(browser, await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/alpha"))));
        screen = await IdpScreenAsync(browser);
        Assert.Contains("name=\"ticket\"", await CallbackBodyAsync(browser, await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/beta"))));
        // SAML の IdP の許可の規則は、OIDC の IdP の応答には当たらない。SAML の応答は、自分の許可の規則（hr）に当てはまらず拒否される。
        factory.ChangeUser("LoginId", "g-alice", 1);
        screen = await IdpScreenAsync(browser);
        var request = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/gamma"));
        var denied = await SamlAcsBodyAsync(browser, "/account/saml/gamma/acs",
            SamlReply(saml, request, "gamma", extra: [new Claim("dept", "sales")]), request.RelayState);
        Assert.DoesNotContain("name=\"ticket\"", denied);
        screen = await IdpScreenAsync(browser);
        request = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/gamma"));
        var allowed = await SamlAcsBodyAsync(browser, "/account/saml/gamma/acs",
            SamlReply(saml, request, "gamma", extra: [new Claim("dept", "hr")]), request.RelayState);
        Assert.Contains("name=\"ticket\"", allowed);
    }

    [Fact]
    public void 属性の規則の設定の誤りは起動時に拒否する()
    {
        void Boom(Action<BridgeOptions> configure, string expected)
        {
            using var factory = new BridgeFactory(configure: o =>
            {
                o.LoginModes = ["Oidc"];
                o.Oidc.Authority = "https://idp.example.com/";
                o.Oidc.ClientId = FakeIdp.ClientId;
                configure(o);
            });
            var ex = Assert.ThrowsAny<Exception>(() => factory.Browser());
            Assert.Contains(expected, ex.ToString());
        }

        Boom(o => o.Oidc.AttributeAccess.Allow = [ValueRule("", "x")], "Attribute");
        Boom(o => o.Oidc.AttributeAccess.Allow = [new IdpAttributeRule { Attribute = "dept" }], "Values");
        Boom(o => o.Oidc.AttributeAccess.Deny = [new IdpAttributeRule { Attribute = "dept", Values = [] }], "Values");
        Boom(o => o.Oidc.AttributeAccess.Deny = [new IdpAttributeRule { Attribute = "dept", Values = ["a"], EmailDomains = ["example.com"] }], "どちらか一方");
        Boom(o => o.Oidc.AttributeAccess.Allow = [ValueRule("dept", "a", "")], "空の値");
        Boom(o => o.Oidc.AttributeAccess.Allow = [ValueRule("dept", "a", "  ")], "空の値");
        Boom(o => o.Oidc.AttributeAccess.Allow = [ValueRule("dept", "a"), ValueRule("dept", "b")], "同じ属性");
        Boom(o => o.Oidc.AttributeAccess.Deny = [DomainRule(null, "example.com"), ValueRule("email", "x")], "同じ属性");
        Boom(o => o.Oidc.AttributeAccess.Allow = [DomainRule(null, "@example.com")], "ドメイン");
        Boom(o => o.Oidc.AttributeAccess.Allow = [ValueRule("bad name", "x")], "使えない文字");
        // 許可と拒否に同じ属性を別々に書くのは正当（許可 A かつ拒否 B の形）。
        using var ok = new BridgeFactory(configure: o =>
        {
            o.LoginModes = ["Oidc"];
            o.Oidc.Authority = "https://idp.example.com/";
            o.Oidc.ClientId = FakeIdp.ClientId;
            o.Oidc.AttributeAccess.Allow = [ValueRule("dept", "a")];
            o.Oidc.AttributeAccess.Deny = [ValueRule("dept", "b")];
        });
        Assert.NotNull(ok.Browser());
    }

    [Fact]
    public async Task SAMLの属性の規則の誤りとIdPごとの規則の誤りも起動時に拒否する()
    {
        using var idp = new FakeSamlIdp();
        void BoomSaml(Action<BridgeOptions> configure, string expected)
        {
            using var factory = SamlFactory(idp, configure);
            var ex = Assert.ThrowsAny<Exception>(() => factory.Browser());
            Assert.Contains(expected, ex.ToString());
        }

        // SAML のメールのドメインは、属性の名前が IdP ごとに違うため、省略できない。
        BoomSaml(o => o.Saml.AttributeAccess.Allow = [DomainRule(null, "example.com")], "Attribute");
        BoomSaml(o => o.Saml.AttributeAccess.Allow = [ValueRule("memberOf", "a"), ValueRule("memberOf", "b")], "同じ属性");
        BoomSaml(o => o.Saml.AttributeAccess.Deny = [new IdpAttributeRule { Attribute = "memberOf" }], "Values");

        await using var oidc = await FakeIdp.StartAsync();
        var entry = OidcEntry(oidc, "alpha", "Alpha");
        entry.Oidc!.AttributeAccess.Allow = [ValueRule("dept", "a"), ValueRule("dept", "b")];
        using var factory2 = MultiFactory([entry]);
        var ex2 = Assert.ThrowsAny<Exception>(() => factory2.Browser());
        Assert.Contains("alpha", ex2.ToString());
        Assert.Contains("同じ属性", ex2.ToString());
    }

    [Fact]
    public void 属性の規則の綴りの違いと型の誤りとLDAP向けの指定は黙って無視せず拒否する()
    {
        static IConfiguration Config(params (string Key, string Value)[] items)
            => new ConfigurationBuilder().AddInMemoryCollection(items.Select(x => new KeyValuePair<string, string?>(x.Key, x.Value))).Build();
        OidcConfigCheck.Validate(Config(("Oidc:AttributeAccess:Allow:0:Attribute", "groups"), ("Oidc:AttributeAccess:Allow:0:Values:0", "a"),
            ("Oidc:AttributeAccess:Deny:0:Attribute", "email"), ("Oidc:AttributeAccess:Deny:0:EmailDomains:0", "example.com"),
            ("Oidc:AttributeAccess:Deny:0:CaseInsensitive", "true")));
        SamlConfigCheck.Validate(Config(("Saml:AttributeAccess:Allow:0:Attribute", "memberOf"), ("Saml:AttributeAccess:Allow:0:Values:0", "a")));
        var typo = Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:AttributeAcces:Allow:0:Attribute", "groups"))));
        Assert.Contains("AttributeAcces", typo.Message);
        Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:AttributeAccess:Allw:0:Attribute", "groups"))));
        Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:AttributeAccess:Allow", "groups"))));
        Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:AttributeAccess:Allow:first:Attribute", "groups"))));
        Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:AttributeAccess:Allow:0:Valuez:0", "a"))));
        Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:AttributeAccess:Allow:0:Values", "a"))));
        Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:AttributeAccess:Allow:0:EmailDomains", "example.com"))));
        Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:AttributeAccess:Allow:0:CaseInsensitive", "yes"))));
        Assert.Throws<InvalidOperationException>(() => SamlConfigCheck.Validate(Config(("Saml:AttributeAccess:Deny:0:Attribut", "memberOf"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Oidc:AttributeAccess:Deny:0:Valuez:0", "x"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Saml:AttributeAccess:Allow", "x"))));
        IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Oidc:AttributeAccess:Deny:0:Attribute", "dept"), ("IdentityProviders:0:Oidc:AttributeAccess:Deny:0:Values:0", "x")));

        // LDAP の属性による許可・拒否は範囲外。LDAP 向け（PasswordLogin）や、IdP の設定の外に書かれていれば拒否する。
        IdpAttributeAccessConfigCheck.ValidateScope(Config(("Oidc:AttributeAccess:Allow:0:Attribute", "groups")));
        foreach (var path in new[] { "PasswordLogin:Ldap:AttributeAccess:Allow:0:Attribute", "PasswordLogin:AttributeAccess:Allow:0:Attribute", "AttributeAccess:Allow:0:Attribute" })
        {
            var ex = Assert.Throws<InvalidOperationException>(() => IdpAttributeAccessConfigCheck.ValidateScope(Config((path, "memberOf"))));
            Assert.Contains("範囲外", ex.Message);
            Assert.DoesNotContain("memberOf", ex.Message);
        }
    }
}
