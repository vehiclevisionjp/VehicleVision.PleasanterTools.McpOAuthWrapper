using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.Core.Ldap;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// LDAP の接続先の複数指定（#462）の試験。LDAP サーバーは偽の実装。実際の AD では確認していない。
public sealed class ChainedLdapTests
{
    private sealed class FakeServer(LdapOutcome outcome) : ILdapAuthenticator
    {
        public int Calls { get; private set; }

        public Task<LdapOutcome> AuthenticateAsync(string loginId, string password, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(outcome);
        }
    }

    [Theory]
    [InlineData(LdapOutcome.Failed, LdapOutcome.Authenticated, LdapOutcome.Authenticated)]
    [InlineData(LdapOutcome.Unavailable, LdapOutcome.Authenticated, LdapOutcome.Authenticated)]
    [InlineData(LdapOutcome.Failed, LdapOutcome.Unavailable, LdapOutcome.Failed)]
    [InlineData(LdapOutcome.Unavailable, LdapOutcome.Failed, LdapOutcome.Failed)]
    [InlineData(LdapOutcome.Unavailable, LdapOutcome.Unavailable, LdapOutcome.Unavailable)]
    public async Task 接続先を順に試し認証できた接続先があれば成功する(LdapOutcome first, LdapOutcome second, LdapOutcome expected)
    {
        FakeServer[] servers = [new(first), new(second)];
        Assert.Equal(expected, await new ChainedLdapAuthenticator(servers).AuthenticateAsync("user", "password", CancellationToken.None));
        Assert.Equal([1, 1], servers.Select(s => s.Calls));
    }

    [Fact]
    public async Task 先の接続先で認証できれば後ろへパスワードを送らない()
    {
        FakeServer[] servers = [new(LdapOutcome.Authenticated), new(LdapOutcome.Authenticated)];
        await new ChainedLdapAuthenticator(servers).AuthenticateAsync("user", "password", CancellationToken.None);
        Assert.Equal([1, 0], servers.Select(s => s.Calls));
    }

    private static PasswordLdapOptions Server(string root) => new() { LdapSearchRoot = root };

    [Theory]
    [InlineData("ldap2.example.com")]
    [InlineData("ldaps://ldap2.example.com")]
    public void 追加の接続先にも接続先の検査を適用する(string root)
    {
        var options = new PasswordLoginOptions { Provider = "LDAP", Ldap = Server("ldaps://ldap1.example.com/dc=example,dc=com") };
        options.AdditionalLdap.Add(Server(root));
        var error = Assert.Throws<InvalidOperationException>(options.Validate);
        Assert.Contains("AdditionalLdap の 0 番目", error.Message);
    }

    [Fact]
    public void 追加の接続先はLDAPを使わない構成と件数の超過を拒否する()
    {
        var options = new PasswordLoginOptions();
        options.AdditionalLdap.Add(Server("ldaps://ldap2.example.com/dc=example,dc=com"));
        Assert.Throws<InvalidOperationException>(options.Validate);
        options.Provider = "LDAP+Local";
        options.Ldap = Server("ldaps://ldap1.example.com/dc=example,dc=com");
        options.Validate();
        options.AdditionalLdap.AddRange(Enumerable.Range(0, PasswordLoginOptions.MaxAdditionalLdap)
            .Select(_ => Server("ldaps://ldap3.example.com/dc=example,dc=com")));
        Assert.Throws<InvalidOperationException>(options.Validate);
    }

    [Theory]
    [InlineData("PasswordLogin:AdditionalLdap:0:LdapSearchRot", "x")]
    [InlineData("PasswordLogin:AdditionalLdap", "x")]
    [InlineData("PasswordLogin:AdditionalLdap:0", "x")]
    [InlineData("PasswordLogin:AdditionalLdap:first:LdapSearchRoot", "x")]
    public void 追加の接続先の綴り違いと形の誤りを起動時に拒否する(string key, string value)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { [key] = value }).Build();
        Assert.Throws<InvalidOperationException>(() => PasswordLoginConfigCheck.Validate(configuration));
    }
}
