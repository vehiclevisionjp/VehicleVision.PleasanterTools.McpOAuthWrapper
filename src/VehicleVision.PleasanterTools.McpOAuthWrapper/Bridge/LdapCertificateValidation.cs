using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// 外部の接続先（OIDC・SAML の IdP）の証明書の検証。LDAP の検証は Core.Ldap が持つ（#419）。システムの信頼（と任意の私的な CA）に照らし、ホスト名の一致も必須にする。検証を無効にする経路は持たない。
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
