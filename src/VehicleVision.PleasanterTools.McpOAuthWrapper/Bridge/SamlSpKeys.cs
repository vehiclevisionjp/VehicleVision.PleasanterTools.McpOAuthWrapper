using System.Security.Cryptography.X509Certificates;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// この製品（SP）の秘密鍵（#463）。AuthnRequest の署名と、暗号化アサーションの復号に使う。どちらも指定がなければ空。
internal sealed class SamlSpKeys : IDisposable
{
    public X509Certificate2? Signing { get; private init; }
    // 署名用の鍵があっても、AuthnRequest に署名するのは設定で有効にしたときだけ（SLO の応答だけに使う構成がある）。
    public bool SignAuthnRequest { get; private init; }
    public IReadOnlyList<X509Certificate2> Decryption { get; private init; } = [];

    // 読み込みの失敗の理由（パスワード・ファイルの中身）は、例外にもログにも含めない。
    public static SamlSpKeys Load(SamlLoginOptions options)
    {
        var loaded = new List<X509Certificate2>();
        try
        {
            X509Certificate2? signing = null;
            if (options.SigningCertificatePath.Length > 0)
            {
                loaded.Add(signing = LoadKey(options.SigningCertificatePath, options.SigningCertificatePassword, "SAML の AuthnRequest の署名用"));
            }

            var decryption = new List<X509Certificate2>();
            foreach (var path in options.DecryptionCertificatePaths)
            {
                var certificate = LoadKey(path, options.DecryptionCertificatePassword, "SAML のアサーションの復号用");
                loaded.Add(certificate);
                decryption.Add(certificate);
            }

            return new SamlSpKeys { Signing = signing, Decryption = decryption, SignAuthnRequest = options.SignAuthnRequest };
        }
        catch
        {
            foreach (var certificate in loaded)
            {
                certificate.Dispose();
            }

            throw;
        }
    }

    private static X509Certificate2 LoadKey(string path, string password, string purpose)
    {
        // 復号用は、世代交代のために期限の切れた旧い鍵も残せるようにしたいが、期限切れを黙って使わないため、有効期間内だけを受け付ける。
        var certificate = BridgeSetup.LoadCertificate(path, "", password, Environment.CurrentDirectory, purpose);
        using var rsa = certificate.GetRSAPrivateKey();
        if (rsa is null || rsa.KeySize < 2048)
        {
            certificate.Dispose();
            throw new InvalidOperationException($"{purpose}証明書は RSA 2048 ビット以上の秘密鍵が必要です。");
        }

        return certificate;
    }

    public void Dispose()
    {
        Signing?.Dispose();
        foreach (var certificate in Decryption)
        {
            certificate.Dispose();
        }
    }
}
