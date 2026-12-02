using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

internal static class CertificateLoader
{
    // ユーザー鍵領域に依存しないコンテキストを選ぶ。EphemeralKeySet は維持し、OS の鍵ストアには永続化しない。
    internal static X509KeyStorageFlags PfxKeyStorageFlags => OperatingSystem.IsWindows()
        ? X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.MachineKeySet
        : X509KeyStorageFlags.EphemeralKeySet;

    internal static X509Certificate2 Load(BridgeOptions options, string root, bool signing,
        Func<CloudCertificateOptions, CancellationToken, Task<byte[]>>? cloudReader = null)
    {
        var purpose = signing ? "署名用" : "暗号化用";
        var path = signing ? options.SigningCertificatePath : options.EncryptionCertificatePath;
        var base64 = signing ? options.SigningCertificateBase64 : options.EncryptionCertificateBase64;
        var thumbprint = signing ? options.SigningCertificateThumbprint : options.EncryptionCertificateThumbprint;
        var cloud = signing ? options.SigningCertificateCloud : options.EncryptionCertificateCloud;
        return LoadCore(options, root, signing, purpose, path, base64, thumbprint, cloud, previous: false, cloudReader)!;
    }

    // 旧世代は検証・復号だけに使う。未指定なら null を返し、自動生成はしない。
    // 有効期限は問わない（期限後も、旧署名のトークンの検証と旧鍵で保護した状態の復号に使うため）。
    internal static X509Certificate2? LoadPrevious(BridgeOptions options, string root, bool signing,
        Func<CloudCertificateOptions, CancellationToken, Task<byte[]>>? cloudReader = null)
    {
        var purpose = signing ? "署名用の旧世代" : "暗号化用の旧世代";
        var path = signing ? options.PreviousSigningCertificatePath : options.PreviousEncryptionCertificatePath;
        var base64 = signing ? options.PreviousSigningCertificateBase64 : options.PreviousEncryptionCertificateBase64;
        var thumbprint = signing ? options.PreviousSigningCertificateThumbprint : options.PreviousEncryptionCertificateThumbprint;
        var cloud = signing ? options.PreviousSigningCertificateCloud : options.PreviousEncryptionCertificateCloud;
        return LoadCore(options, root, signing, purpose, path, base64, thumbprint, cloud, previous: true, cloudReader);
    }

    private static X509Certificate2? LoadCore(BridgeOptions options, string root, bool signing, string purpose,
        string path, string base64, string thumbprint, CloudCertificateOptions cloud, bool previous,
        Func<CloudCertificateOptions, CancellationToken, Task<byte[]>>? cloudReader)
    {
        var cloudSpecified = !string.IsNullOrWhiteSpace(cloud.Provider) || !string.IsNullOrWhiteSpace(cloud.SecretId)
            || !string.IsNullOrWhiteSpace(cloud.Region) || !string.IsNullOrWhiteSpace(cloud.Version)
            || cloud.OciAuthentication != "InstancePrincipal" || cloud.OciConfigProfile != "DEFAULT";
        var sources = new[] { !string.IsNullOrWhiteSpace(path), !string.IsNullOrWhiteSpace(base64),
            !string.IsNullOrWhiteSpace(thumbprint), cloudSpecified }.Count(value => value);
        if (sources > 1)
        {
            throw new InvalidOperationException($"{purpose}証明書は Path、Base64、Thumbprint、Cloud のいずれか一つだけを設定してください。");
        }

        if (previous && sources == 0)
        {
            return null;
        }

        X509Certificate2 certificate;
        byte[]? pfx = null;
        var operation = "source-selection";
        try
        {
            if (!string.IsNullOrWhiteSpace(thumbprint))
            {
                operation = "store-read";
                certificate = LoadStore(thumbprint, options.CertificateStoreName, options.CertificateStoreLocation);
            }
            else if (cloudSpecified)
            {
                operation = "cloud-read";
                CloudCertificateReader.Validate(cloud);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
                pfx = (cloudReader ?? CloudCertificateReader.ReadAsync)(cloud, timeout.Token).GetAwaiter().GetResult();
                operation = "pfx-import";
                certificate = X509CertificateLoader.LoadPkcs12(pfx, options.CertificatePassword, PfxKeyStorageFlags);
            }
            else if (sources == 1)
            {
                operation = "configured-pfx-read";
                certificate = BridgeSetup.LoadCertificate(path, base64, options.CertificatePassword, root, purpose,
                    requireValidPeriod: !previous);
            }
            else
            {
                certificate = LoadOrCreate(Path.Combine(Path.GetFullPath(options.StateDirectory, root), "certificates"), signing,
                    options.CertificatePassword, ref operation);
            }

            operation = "certificate-validation";
            Validate(certificate, purpose, signing, requireValidPeriod: !previous);
            return certificate;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // SDK の例外や設定値には秘密値を含む可能性があるため、内部例外も公開しない。
            throw new InvalidOperationException($"{purpose}証明書を読み込めません（段階: {operation}、種類: {ex.GetType().Name}、コード: 0x{ex.HResult:X8}）。設定方式、PFX、秘密鍵、有効期限、保存先の権限、クラウド認証を確認してください。");
        }
        finally
        {
            if (pfx is not null)
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
    }

    private static X509Certificate2 LoadStore(string thumbprint, string name, string location)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("証明書ストア方式は Windows 専用です。");
        }

        if (!Enum.TryParse<StoreName>(name, ignoreCase: true, out var storeName) || !Enum.IsDefined(storeName)
            || !Enum.TryParse<StoreLocation>(location, ignoreCase: true, out var storeLocation) || !Enum.IsDefined(storeLocation))
        {
            throw new InvalidOperationException("証明書ストア名と場所を確認してください。");
        }

        var normalized = string.Concat(thumbprint.Where(character => !char.IsWhiteSpace(character)));
        if (normalized.Length != 40 || normalized.Any(character => !Uri.IsHexDigit(character)))
        {
            throw new InvalidOperationException("証明書の拇印を確認してください。");
        }

        using var store = new X509Store(storeName, storeLocation);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var matches = store.Certificates.Find(X509FindType.FindByThumbprint, normalized, validOnly: false);
        try
        {
            if (matches.Count != 1)
            {
                throw new InvalidOperationException("証明書を一意に取得できません。");
            }
            // 非エクスポート鍵も OS プロバイダーを通して利用できる。
            return new X509Certificate2(matches[0]);
        }
        finally
        {
            foreach (var match in matches)
            {
                match.Dispose();
            }
        }
    }

    private static X509Certificate2 LoadOrCreate(string directory, bool signing, string password, ref string operation)
    {
        operation = "directory-create";
        CreateProtectedDirectory(directory);
        var path = Path.Combine(directory, signing ? "signing.pfx" : "encryption.pfx");
        if (!File.Exists(path))
        {
            operation = "rsa-create";
            using var rsa = RSA.Create(4096);
            var request = new CertificateRequest(signing ? "CN=McpOAuthWrapper Signing" : "CN=McpOAuthWrapper Encryption",
                rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(signing
                ? X509KeyUsageFlags.DigitalSignature : X509KeyUsageFlags.KeyEncipherment, critical: true));
            var now = DateTimeOffset.UtcNow;
            operation = "certificate-create";
            using var generated = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));
            operation = "pfx-export";
            var pfx = generated.Export(X509ContentType.Pfx, password);
            var temporary = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".pfx");
            try
            {
                var fileOptions = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
                if (!OperatingSystem.IsWindows())
                {
                    fileOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                operation = "pfx-write";
                using (var file = new FileStream(temporary, fileOptions))
                {
                    file.Write(pfx);
                    operation = "pfx-flush";
                    file.Flush(flushToDisk: true);
                }
                // 同時起動時は先に保存された証明書を採用する。既存ファイルを上書きしない。
                operation = "pfx-publish";
                try { File.Move(temporary, path, overwrite: false); }
                catch (IOException) when (File.Exists(path)) { }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
                if (File.Exists(temporary))
                {
                    File.Delete(temporary);
                }
            }
        }
        operation = "pfx-import";
        return X509CertificateLoader.LoadPkcs12FromFile(path, password, PfxKeyStorageFlags);
    }

    private static void CreateProtectedDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var home = Environment.GetEnvironmentVariable("HOME");
            if (IsAppServiceDataDirectory(path, home,
                Environment.GetEnvironmentVariable("WEBSITE_SITE_NAME"),
                Environment.GetEnvironmentVariable("WEBSITE_INSTANCE_ID")))
            {
                // App Service の HOME はアプリ専用の永続共有。worker の SID に固定せず、プラットフォームの分離を使う。
                // 公開コンテンツやリンク先に秘密鍵を置かないよう、HOME/data の実ディレクトリーに限定する。
                var homePath = Path.GetFullPath(home!);
                for (DirectoryInfo? current = new(Path.GetFullPath(path)); current is not null
                    && !string.Equals(current.FullName, homePath, StringComparison.OrdinalIgnoreCase); current = current.Parent)
                {
                    if (current.Exists && current.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        throw new InvalidOperationException("App Service の証明書保存先にリンクは使用できません。");
                    }
                }
                Directory.CreateDirectory(path);
                return;
            }

            using var identity = WindowsIdentity.GetCurrent();
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(path).Create(security);
        }
        else
        {
            Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        // 既存の領域の権限は変更しない。共有時は配置側で実行アカウントだけに権限を設定する。
    }

    internal static bool IsAppServiceDataDirectory(string path, string? home, string? siteName, string? instanceId)
    {
        if (string.IsNullOrWhiteSpace(home) || string.IsNullOrWhiteSpace(siteName) || string.IsNullOrWhiteSpace(instanceId)
            || !Path.IsPathFullyQualified(home) || !Path.IsPathFullyQualified(path))
        {
            return false;
        }

        var relative = Path.GetRelativePath(Path.Combine(Path.GetFullPath(home), "data"), Path.GetFullPath(path));
        return !Path.IsPathRooted(relative) && relative != ".."
            && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal);
    }

    private static void Validate(X509Certificate2 certificate, string purpose, bool signing, bool requireValidPeriod)
    {
        try
        {
            if (!certificate.HasPrivateKey || (requireValidPeriod && (certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow
                || certificate.NotBefore.ToUniversalTime() > DateTime.UtcNow)))
            {
                throw new InvalidOperationException($"{purpose}証明書の秘密鍵と有効期限を確認してください。");
            }

            using var rsa = certificate.GetRSAPrivateKey();
            if (rsa is null || rsa.KeySize < 2048)
            {
                throw new InvalidOperationException("RSA 2048 ビット以上の秘密鍵が必要です。");
            }

            var usage = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (usage is not null && !usage.KeyUsages.HasFlag(signing ? X509KeyUsageFlags.DigitalSignature : X509KeyUsageFlags.KeyEncipherment))
            {
                throw new InvalidOperationException("証明書の用途を確認してください。");
            }
            // 秘密鍵へのアクセス権も起動時に確認する。
            var probe = new byte[] { 1, 2, 3 };
            if (signing)
            {
                rsa.SignData(probe, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            else
            {
                rsa.Decrypt(rsa.Encrypt(probe, RSAEncryptionPadding.OaepSHA256), RSAEncryptionPadding.OaepSHA256);
            }
        }
        catch
        {
            certificate.Dispose();
            throw;
        }
    }
}
