using System.DirectoryServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using VehicleVision.PleasanterTools.Core.Ldap;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// ADSI の呼び出し。指定の名前とパスワードでバインドして検索し、一致したエントリの DN（最大 2 件）を返す。試験で差し替える。
internal interface IAdsiDirectory
{
    IReadOnlyList<string> Find(string bindName, string password, string filter);
}

// ADSI 方式（#417。Windows のみ）。本体の ADSI 方式と同じく、利用者自身の資格情報で検索する（検索用アカウントは使わない）。
// 通信は LDAPS に固定し、証明書は Windows が信頼の一覧とホスト名で検証する（検証を外す指定は持たない）。
// 本体と違い、検索で 1 件に決まったエントリの DN と入力パスワードでもう一度バインドして、本人と対象が同じことを確かめる。
internal sealed class AdsiLdapAuthenticator(PasswordLdapOptions options, IAdsiDirectory directory, ILogger<AdsiLdapAuthenticator>? logger = null)
    : ILdapAuthenticator
{
    // ERROR_LOGON_FAILURE の HRESULT。誤パスワード・存在しない利用者・停止などで返る。
    private const int LogonFailure = unchecked((int)0x8007052E);

    public async Task<LdapOutcome> AuthenticateAsync(string loginId, string password, CancellationToken cancellationToken)
    {
        // 空のパスワードは検証しない。ADSI は、空の資格情報を匿名やプロセスの資格情報でのバインドにすることがある。
        if (string.IsNullOrEmpty(loginId) || loginId.Any(char.IsControl) || string.IsNullOrEmpty(password))
        {
            return LdapOutcome.Failed;
        }

        var settings = options.ToConnectionSettings();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(settings.Timeout);
        try
        {
            // ADSI は同期で取り消しを受け取らないため、別のスレッドで実行して時間の上限で打ち切る。
            return await Task.Run(Verify, timeout.Token).WaitAsync(timeout.Token);
        }
        catch (COMException ex) when (ex.HResult == LogonFailure)
        {
            return LdapOutcome.Failed;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // 例外の本文には接続先などが含まれ得るため、種類と番号だけを記録する。
            logger?.LogWarning("LDAP（ADSI）を検証できませんでした（{Kind} 0x{Code:X8}）。接続先・TLS 証明書（Windows の信頼の一覧）・検索の基点を確認してください。",
                ex.GetType().Name, ex.HResult);
            return LdapOutcome.Unavailable;
        }

        LdapOutcome Verify()
        {
            var bindName = options.LdapLoginPattern.Length > 0 ? options.LdapLoginPattern.Replace("{loginId}", loginId) : loginId;
            var filter = LdapFilter.Build(settings, loginId);
            var found = directory.Find(bindName, password, filter);
            if (found.Count != 1 || found[0].Length == 0)
            {
                return LdapOutcome.Failed;
            }

            var confirmed = directory.Find(found[0], password, filter);
            return confirmed.Count == 1 && string.Equals(confirmed[0], found[0], StringComparison.OrdinalIgnoreCase)
                ? LdapOutcome.Authenticated
                : LdapOutcome.Failed;
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class SystemAdsiDirectory(PasswordLdapOptions options) : IAdsiDirectory
{
    // LDAPS の単純バインドだけ。Secure（Kerberos／NTLM）や暗号化なしは使わない。
    internal const AuthenticationTypes Authentication = AuthenticationTypes.SecureSocketsLayer;

    public IReadOnlyList<string> Find(string bindName, string password, string filter)
    {
        var settings = options.ToConnectionSettings();
        var host = settings.Host.Contains(':') && !settings.Host.StartsWith('[') ? $"[{settings.Host}]" : settings.Host;
        var limit = settings.Timeout;
        using var entry = new DirectoryEntry($"LDAP://{host}:{settings.Port}/{settings.BaseDn}", bindName, password, Authentication);
        using var searcher = new DirectorySearcher(entry, filter, ["distinguishedName"], SearchScope.Subtree)
        {
            // 参照は追わない（資格情報を別のサーバーへ送らないため）。
            ReferralChasing = ReferralChasingOption.None,
            SizeLimit = 2,
            ClientTimeout = limit,
            ServerTimeLimit = limit
        };
        using var results = searcher.FindAll();
        return results.Cast<SearchResult>().Take(2)
            .Select(result => result.Properties["distinguishedName"] is { Count: > 0 } values ? values[0]?.ToString() ?? "" : "")
            .ToArray();
    }
}
