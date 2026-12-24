using VehicleVision.PleasanterTools.Core.Ldap;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// LDAP の接続先を順に試す（#462）。本体の LdapParameters と同じく、認証できた接続先があれば成功とする。
// 接続できない接続先は飛ばして次へ進む。1 つでも認証の失敗があれば Failed、すべて検証できなければ Unavailable。
// 接続先ごとの条件（暗号化と証明書の検証、空パスワードの拒否、エスケープ）は、それぞれの認証器が適用する。
internal sealed class ChainedLdapAuthenticator(IReadOnlyList<ILdapAuthenticator> servers) : ILdapAuthenticator
{
    public async Task<LdapOutcome> AuthenticateAsync(string loginId, string password, CancellationToken cancellationToken)
    {
        var result = LdapOutcome.Unavailable;
        foreach (var server in servers)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var outcome = await server.AuthenticateAsync(loginId, password, cancellationToken);
            if (outcome == LdapOutcome.Authenticated)
            {
                return outcome;
            }

            if (outcome == LdapOutcome.Failed)
            {
                result = outcome;
            }
        }

        return result;
    }
}
