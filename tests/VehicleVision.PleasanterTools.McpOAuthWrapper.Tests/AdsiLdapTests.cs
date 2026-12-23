using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using VehicleVision.PleasanterTools.Core.Ldap;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ADSI 方式（#417）の試験。Active Directory は使わない。検証の流れは偽のディレクトリで、
// 証明書の検証は、Windows の ADSI を手元の TLS の待ち受けへ実際に接続して確かめる。
public sealed class AdsiLdapTests
{
    private const string Password = "probe-secret";

    private sealed class WindowsFactAttribute : FactAttribute
    {
        public WindowsFactAttribute()
        {
            if (!OperatingSystem.IsWindows())
            {
                Skip = "ADSI は Windows だけで動きます。";
            }
        }
    }

    private static PasswordLdapOptions Options(string root = "ldaps://ad.example.test/dc=example,dc=test") =>
        new() { DsProvider = "ADSI", LdapSearchRoot = root };

    private sealed class FakeDirectory(Func<string, string, IReadOnlyList<string>> find) : IAdsiDirectory
    {
        public List<(string BindName, string Filter)> Calls { get; } = [];

        public IReadOnlyList<string> Find(string bindName, string password, string filter)
        {
            Calls.Add((bindName, filter));
            return find(bindName, password);
        }
    }

    [Fact]
    public async Task 利用者の名前で検索して見つかったDNでもう一度確かめる()
    {
        var directory = new FakeDirectory((_, _) => ["CN=Alice,DC=example,DC=test"]);
        var options = Options();
        options.LdapLoginPattern = "{loginId}@example.test";
        var outcome = await new AdsiLdapAuthenticator(options, directory).AuthenticateAsync("a*lice", Password, CancellationToken.None);
        Assert.Equal(LdapOutcome.Authenticated, outcome);
        Assert.Equal(["a*lice@example.test", "CN=Alice,DC=example,DC=test"], directory.Calls.Select(c => c.BindName));
        Assert.All(directory.Calls, c => Assert.Equal("(sAMAccountName=a\\2alice)", c.Filter));
    }

    [Fact]
    public async Task 一件に決まらないか本人でなければ認証しない()
    {
        foreach (var found in new IReadOnlyList<string>[] { [], ["CN=A", "CN=B"], [""] })
        {
            var outcome = await new AdsiLdapAuthenticator(Options(), new FakeDirectory((_, _) => found))
                .AuthenticateAsync("alice", Password, CancellationToken.None);
            Assert.Equal(LdapOutcome.Failed, outcome);
        }

        // バインドした名前とは別の利用者が検索に一致し、その DN ではパスワードが通らない場合。
        var other = new FakeDirectory((bindName, _) => bindName.StartsWith("CN=", StringComparison.Ordinal)
            ? throw new COMException("logon", unchecked((int)0x8007052E))
            : ["CN=Bob"]);
        Assert.Equal(LdapOutcome.Failed, await new AdsiLdapAuthenticator(Options(), other).AuthenticateAsync("bob", Password, CancellationToken.None));
    }

    [Fact]
    public async Task 空のパスワードはディレクトリへ送らない()
    {
        var directory = new FakeDirectory((_, _) => ["CN=Alice"]);
        Assert.Equal(LdapOutcome.Failed, await new AdsiLdapAuthenticator(Options(), directory).AuthenticateAsync("alice", "", CancellationToken.None));
        Assert.Empty(directory.Calls);
    }

    [Fact]
    public async Task 接続できないときは検証できない扱いにする()
    {
        var directory = new FakeDirectory((_, _) => throw new COMException("down", unchecked((int)0x8007203A)));
        Assert.Equal(LdapOutcome.Unavailable,
            await new AdsiLdapAuthenticator(Options(), directory).AuthenticateAsync("alice", Password, CancellationToken.None));
    }

    [Theory]
    [InlineData("ldap://ad.example.test/dc=example,dc=test", "", "", true, "LDAPS")]
    [InlineData("ldaps://ad.example.test/dc=example,dc=test", "ca.pem", "", true, "CaCertificatePath")]
    [InlineData("ldaps://ad.example.test/dc=example,dc=test", "", "domain", true, "LdapLoginPattern")]
    [InlineData("ldaps://ad.example.test/dc=example,dc=test", "", "", false, "Windows")]
    public void ADSI方式で使えない設定は起動を拒否する(string root, string ca, string pattern, bool isWindows, string expected)
    {
        var options = Options(root);
        options.CaCertificatePath = ca;
        options.LdapLoginPattern = pattern;
        Assert.Contains(expected, Assert.Throws<InvalidOperationException>(() => options.Validate(isWindows)).Message);
    }

    [Fact]
    public void 既定と空のDsProviderはADSIを使わず不明な値は拒否する()
    {
        Assert.False(new PasswordLdapOptions().UsesAdsi);
        var options = Options();
        options.DsProvider = "Unknown";
        Assert.Contains("DsProvider", Assert.Throws<InvalidOperationException>(() => options.Validate(true)).Message);
    }

    // 信頼していない証明書の相手には、パスワードを送らないことを確かめる（規約 7 の特例 1）。
    [WindowsFact]
    public async Task 証明書を検証できない相手にはパスワードを送らない()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        foreach (var host in new[] { "localhost", "127.0.0.1" })
        {
            using var server = new TlsProbe();
            var options = Options($"ldaps://{host}:{server.Port}/dc=example,dc=test");
            var outcome = await new AdsiLdapAuthenticator(options, new SystemAdsiDirectory(options))
                .AuthenticateAsync("alice", Password, CancellationToken.None);
            Assert.Equal(LdapOutcome.Unavailable, outcome);
            var received = await server.FirstConnection.WaitAsync(TimeSpan.FromSeconds(20));
            Assert.True(received.UsedTls);
            Assert.False(server.SawPassword);
        }
    }

    // LDAPS の代わりに、信頼されない自己署名の証明書で待ち受け、受け取った内容にパスワードがあるかを記録する。
    private sealed class TlsProbe : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Any, 0);
        private readonly X509Certificate2 _certificate;
        private readonly TaskCompletionSource<(bool UsedTls, int Bytes)> _first = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private volatile bool _sawPassword;

        public TlsProbe()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            request.CertificateExtensions.Add(names.Build());
            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
            _certificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
            _listener.Start();
            _ = AcceptAsync();
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public bool SawPassword => _sawPassword;
        public Task<(bool UsedTls, int Bytes)> FirstConnection => _first.Task;

        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    _ = ReadAsync(await _listener.AcceptTcpClientAsync());
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                // 試験の終わりに待ち受けを閉じた。
            }
        }

        private async Task ReadAsync(TcpClient client)
        {
            using var owned = client;
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var buffer = new byte[4096];
            var usedTls = false;
            var bytes = 0;
            try
            {
                var first = new byte[1];
                if (await client.Client.ReceiveAsync(first, SocketFlags.Peek, limit.Token) == 0)
                {
                    return;
                }

                usedTls = first[0] == 0x16;
                Stream stream = client.GetStream();
                if (usedTls)
                {
                    var tls = new SslStream(stream);
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = _certificate }, limit.Token);
                    stream = tls;
                }

                bytes = await stream.ReadAsync(buffer, limit.Token);
                _sawPassword |= Encoding.UTF8.GetString(buffer, 0, bytes).Contains(Password, StringComparison.Ordinal);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException or SocketException)
            {
                // 相手が証明書を拒否して切断した。
            }
            finally
            {
                _first.TrySetResult((usedTls, bytes));
            }
        }

        public void Dispose()
        {
            _listener.Stop();
            _certificate.Dispose();
        }
    }
}
