using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Novell.Directory.Ldap;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public enum LdapOutcome
{
    // 検索で 1 件のエントリが見つかり、その DN と入力パスワードでのバインドに成功した。
    Authenticated,
    // 誤パスワード、見つからない、複数に一致、空パスワードなど（利用者には区別しない）。
    Failed,
    // 接続・TLS（証明書の検証を含む）・検索用アカウントのバインド・設定の誤りなど、LDAP として検証できなかった。
    Unavailable
}

public interface ILdapAuthenticator
{
    Task<LdapOutcome> AuthenticateAsync(string loginId, string password, CancellationToken cancellationToken);
}

// RFC 4515 の検索フィルターの値のエスケープ。
public static class LdapFilter
{
    public static string Escape(string value)
    {
        var builder = new StringBuilder(value.Length + 8);
        foreach (var c in value)
        {
            switch (c)
            {
                case '\\': builder.Append("\\5c"); break;
                case '*': builder.Append("\\2a"); break;
                case '(': builder.Append("\\28"); break;
                case ')': builder.Append("\\29"); break;
                case '\0': builder.Append("\\00"); break;
                default: builder.Append(c); break;
            }
        }

        return builder.ToString();
    }

    public static string Build(PasswordLdapOptions options, string loginId)
    {
        var escaped = Escape(loginId);
        return options.LdapSearchPattern.Length > 0
            ? options.LdapSearchPattern.Replace("{loginId}", escaped, StringComparison.Ordinal)
            : $"({options.LdapSearchProperty}={escaped})";
    }
}

// LDAP サーバーの証明書の検証。システムの信頼（と任意の私的な CA）に照らし、ホスト名の一致も必須にする。検証を無効にする経路は持たない。
internal static class LdapCertificateValidation
{
    public static bool Validate(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors, X509Certificate2Collection? customRoots)
    {
        if (errors == SslPolicyErrors.None)
        {
            return true;
        }

        // 証明書の欠落とホスト名の不一致は、信頼の起点を足しても許さない。
        if (certificate is null || (errors & (SslPolicyErrors.RemoteCertificateNotAvailable | SslPolicyErrors.RemoteCertificateNameMismatch)) != 0)
        {
            return false;
        }

        if (customRoots is not { Count: > 0 })
        {
            return false;
        }

        using var leaf = new X509Certificate2(certificate);
        using var custom = new X509Chain();
        custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        custom.ChainPolicy.CustomTrustStore.AddRange(customRoots);
        custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (chain is not null)
        {
            foreach (var element in chain.ChainElements.Skip(1))
            {
                custom.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }

        return custom.Build(leaf);
    }
}

// Novell 方式。検索用アカウントで DN を引き、見つけた DN と入力パスワードで再バインドする。Pleasanter 本体と同じ Novell.Directory.Ldap.NETStandard。
// パスワードは引数としてだけ受け、フィールド・ログ・例外に残さない。接続はログインのたびに作り、終わると閉じる。
public sealed class NovellLdapAuthenticator : ILdapAuthenticator
{
    private readonly PasswordLdapOptions _options;
    private readonly LdapTarget _target;
    private readonly X509Certificate2Collection? _customRoots;
    private readonly ILogger<NovellLdapAuthenticator> _logger;

    public NovellLdapAuthenticator(BridgeOptions options, ILogger<NovellLdapAuthenticator> logger)
    {
        _options = options.PasswordLogin.Ldap;
        _target = _options.Target;
        _logger = logger;
        if (_options.CaCertificatePath.Length > 0)
        {
            _customRoots = [];
            _customRoots.ImportFromPemFile(_options.CaCertificatePath);
        }
    }

    public async Task<LdapOutcome> AuthenticateAsync(string loginId, string password, CancellationToken cancellationToken)
    {
        // 空のパスワードは検証せず失敗。LDAP によっては、DN 指定の空パスワードのバインドを匿名の成功として扱う。
        if (loginId.Length == 0 || password.Length == 0)
        {
            return LdapOutcome.Failed;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(_options.TimeoutSeconds));
        var step = "接続";
        try
        {
            var connectionOptions = new LdapConnectionOptions()
                .ConfigureSslProtocols(SslProtocols.Tls12 | SslProtocols.Tls13)
                .ConfigureRemoteCertificateValidationCallback((_, certificate, chain, errors) =>
                    LdapCertificateValidation.Validate(certificate, chain, errors, _customRoots));
            if (_target.ImplicitTls)
            {
                connectionOptions.UseSsl();
            }

            using var connection = new LdapConnection(connectionOptions);
            await connection.ConnectAsync(_target.Host, _target.Port, timeout.Token);
            if (!_target.ImplicitTls)
            {
                step = "StartTLS";
                await connection.StartTlsAsync(timeout.Token);
            }

            step = "検索用アカウントのバインド";
            if (_options.LdapSyncUser.Length > 0)
            {
                await connection.BindAsync(LdapConnection.LdapV3, _options.LdapSyncUser, _options.LdapSyncPassword, timeout.Token);
            }

            step = "検索";
            // DN だけを取り、属性は取らない。一意でないときの曖昧な認証を避けるため 2 件まで。
            var constraints = new LdapSearchConstraints { MaxResults = 2 };
            var results = await connection.SearchAsync(_target.BaseDn, LdapConnection.ScopeSub, LdapFilter.Build(_options, loginId),
                ["1.1"], false, constraints, timeout.Token);
            var dns = new List<string>();
            try
            {
                await foreach (var entry in results.WithCancellation(timeout.Token))
                {
                    dns.Add(entry.Dn);
                }
            }
            catch (LdapException ex) when (ex.ResultCode == LdapException.SizeLimitExceeded)
            {
                dns.Add("");
                dns.Add("");
            }

            if (dns.Count != 1 || string.IsNullOrEmpty(dns[0]))
            {
                _logger.LogInformation("LDAP の検索で 1 件に特定できませんでした（{Count} 件）。", dns.Count);
                return LdapOutcome.Failed;
            }

            step = "利用者のバインド";
            try
            {
                await connection.BindAsync(LdapConnection.LdapV3, dns[0], password, timeout.Token);
            }
            catch (LdapException ex) when (ex.ResultCode is LdapException.InvalidCredentials or LdapException.InappropriateAuthentication
                or LdapException.InvalidDnSyntax or LdapException.NoSuchObject or LdapException.UnwillingToPerform)
            {
                _logger.LogInformation("LDAP の利用者のバインドに失敗しました（結果コード {ResultCode}）。", ex.ResultCode);
                return LdapOutcome.Failed;
            }

            return LdapOutcome.Authenticated;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // 例外のメッセージには接続先などが含まれ得るため、種類と段階だけを記録する（入力・パスワードは含まれない）。
            _logger.LogWarning("LDAP を検証できませんでした（段階 {Step}、{Kind}）。接続先・TLS 証明書・検索用アカウント・検索の基点を確認してください。",
                step, ex is LdapException le ? $"LDAP 結果コード {le.ResultCode}" : ex.GetType().Name);
            return LdapOutcome.Unavailable;
        }
    }
}
