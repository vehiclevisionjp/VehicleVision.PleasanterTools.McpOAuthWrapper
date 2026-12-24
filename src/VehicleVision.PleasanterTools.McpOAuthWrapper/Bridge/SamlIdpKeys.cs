using System.Security.Cryptography.X509Certificates;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public sealed record SamlIdpSnapshot(string SsoUrl, IReadOnlyList<X509Certificate2> Certificates, DateTime FetchedAtUtc,
    string? SingleLogoutUrl = null);

/// <summary>
/// IdP の SSO の URL と署名用の証明書。設定のファイル（静的）か、メタデータの URL（取得して自動更新）から得る。
/// メタデータは HTTPS だけ・リダイレクトに従わない・大きさと時間を制限・EntityID の一致を要求する。取得に失敗しても、
/// 直前に取得できた内容を使い続ける（IdP の一時停止でログインを止めない）。取り直しは MinimumRefreshMinutes に 1 回までに制限する。
/// </summary>
public sealed class SamlIdpKeys : IDisposable
{
    private const int MaxMetadataBytes = 2 * 1024 * 1024;

    private readonly SamlLoginOptions options;
    private readonly string providerId;
    private readonly ILogger<SamlIdpKeys> logger;
    private readonly TimeProvider time;
    private readonly HttpClient? http;
    private readonly SemaphoreSlim gate = new(1, 1);
    private SamlIdpSnapshot? snapshot;
    private DateTime lastAttemptUtc = DateTime.MinValue;

    public SamlIdpKeys(BridgeOptions bridge, ILogger<SamlIdpKeys> logger, TimeProvider? timeProvider = null)
        : this(bridge.Saml, IdpProvider.LegacySamlId, logger, timeProvider)
    {
    }

    public SamlIdpKeys(SamlLoginOptions options, string providerId, ILogger<SamlIdpKeys> logger, TimeProvider? timeProvider = null)
    {
        this.options = options;
        this.providerId = providerId;
        this.logger = logger;
        time = timeProvider ?? TimeProvider.System;
        SpKeys = SamlSpKeys.Load(options);
        if (options.UsesMetadata)
        {
            var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(options.TimeoutSeconds) };
            if (options.CaCertificatePath.Length > 0)
            {
                var roots = new X509Certificate2Collection();
                roots.ImportFromPemFile(options.CaCertificatePath);
                handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, chain, errors) => LdapCertificateValidation.Validate(certificate, chain, errors, roots);
            }

            http = new HttpClient(handler, true) { Timeout = TimeSpan.FromSeconds(options.TimeoutSeconds), MaxResponseContentBufferSize = MaxMetadataBytes };
        }
        else
        {
            snapshot = new SamlIdpSnapshot(options.SingleSignOnUrl, LoadFiles(options), time.GetUtcNow().UtcDateTime,
                options.SingleLogoutUrl.Length > 0 ? options.SingleLogoutUrl : null);
        }
    }

    // この製品側の鍵（署名・復号）。
    internal SamlSpKeys SpKeys { get; }

    // 有効期間内（NotBefore ≤ 今 < NotAfter）の証明書だけを、署名の検証に使う。
    private static bool IsCurrent(X509Certificate2 certificate, DateTime nowUtc)
        => certificate.NotBefore.ToUniversalTime() <= nowUtc && certificate.NotAfter.ToUniversalTime() > nowUtc;

    private static List<X509Certificate2> LoadFiles(SamlLoginOptions options)
    {
        var certificates = new List<X509Certificate2>();
        try
        {
            foreach (var path in options.SigningCertificatePaths)
            {
                certificates.Add(X509CertificateLoader.LoadCertificateFromFile(path));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            foreach (var loaded in certificates)
            {
                loaded.Dispose();
            }

            throw new InvalidOperationException("Saml:SigningCertificatePaths の公開証明書を読み込めません。配置先・読み取り権限・CER／PEM の形式を確認してください。");
        }

        return certificates;
    }

    // 起動時の検査。静的な設定は、証明書を読めて、有効期間内のものが 1 つ以上あることを要求する。
    internal static void CheckStatic(SamlLoginOptions options)
    {
        if (options.UsesMetadata)
        {
            return;
        }

        var certificates = LoadFiles(options);
        try
        {
            if (!certificates.Any(c => IsCurrent(c, DateTime.UtcNow)))
            {
                throw new InvalidOperationException("Saml:SigningCertificatePaths に有効期間内の IdP の公開証明書がありません。証明書の更新とサーバーの時刻を確認してください。");
            }
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    // 現在の SSO の URL と、有効期間内の証明書。メタデータが未取得または古いときは取得する。取得できず内容もないときは null。
    public async Task<SamlIdpSnapshot?> GetAsync(CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var current = snapshot;
        if (options.UsesMetadata && (current is null || now - current.FetchedAtUtc >= TimeSpan.FromMinutes(options.AutomaticRefreshMinutes)))
        {
            await RefreshAsync(cancellationToken);
            current = snapshot;
        }

        return Current(current, now);
    }

    // 署名の検証に失敗したときの取り直し（鍵の世代交代の直後）。MinimumRefreshMinutes に 1 回まで。取り直したら true。
    public async Task<bool> RefreshForSignatureFailureAsync(CancellationToken cancellationToken)
    {
        if (!options.UsesMetadata)
        {
            return false;
        }

        return await RefreshAsync(cancellationToken);
    }

    private SamlIdpSnapshot? Current(SamlIdpSnapshot? value, DateTime nowUtc)
    {
        if (value is null)
        {
            return null;
        }

        var certificates = value.Certificates.Where(c => IsCurrent(c, nowUtc)).ToList();
        return certificates.Count == 0 ? null : value with { Certificates = certificates };
    }

    private async Task<bool> RefreshAsync(CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken);
        try
        {
            var now = time.GetUtcNow().UtcDateTime;
            // 取得に失敗した直後の連打（IdP への負荷・偽の署名による取得の誘発）を、最小の間隔で抑える。
            // 内容が 1 つもない間（最初の取得の失敗）は、復旧にすぐ追随できるよう短い間隔にする。
            var minimum = snapshot is null ? TimeSpan.FromSeconds(10) : TimeSpan.FromMinutes(options.MinimumRefreshMinutes);
            if (now - lastAttemptUtc < minimum)
            {
                return false;
            }

            lastAttemptUtc = now;
            try
            {
                using var response = await http!.GetAsync(options.IdpMetadataUrl, HttpCompletionOption.ResponseContentRead, cancellationToken);
                if (!response.IsSuccessStatusCode)
                {
                    logger.LogWarning("SAML の IdP のメタデータを取得できません（分類 HTTP {Status}、ID {ProviderId}）。直前の内容があれば使い続けます。", (int)response.StatusCode, providerId);
                    return false;
                }

                var body = await response.Content.ReadAsStringAsync(cancellationToken);
                var (sso, certificateBytes, failure) = SamlRules.ParseMetadata(body, options.IdpEntityId);
                if (failure is not null || sso is null)
                {
                    logger.LogWarning("SAML の IdP のメタデータを使えません（分類 {Reason}、ID {ProviderId}）。直前の内容があれば使い続けます。", failure, providerId);
                    return false;
                }

                if (!Uri.TryCreate(sso, UriKind.Absolute, out var ssoUri) || ssoUri.Scheme != "https" && !(ssoUri.Scheme == "http" && ssoUri.IsLoopback && IsLoopbackMetadata()))
                {
                    logger.LogWarning("SAML の IdP のメタデータの SSO の URL が HTTPS ではないため使いません（ID {ProviderId}）。", providerId);
                    return false;
                }

                var certificates = certificateBytes.Select(b => X509CertificateLoader.LoadCertificate(b)).ToList();
                // 古い証明書は、検証の途中で使われているかもしれないため、Dispose せずに回収へ任せる。
                var slo = options.SingleLogout ? SamlRules.ParseSingleLogoutUrl(body, options.IdpEntityId) : null;
                if (slo is not null && (!Uri.TryCreate(slo, UriKind.Absolute, out var sloUri)
                    || (sloUri.Scheme != "https" && !(sloUri.Scheme == "http" && sloUri.IsLoopback && IsLoopbackMetadata()))))
                {
                    slo = null;
                }

                if (options.SingleLogout && slo is null)
                {
                    logger.LogWarning("SAML の IdP のメタデータに、使える SLO の URL（HTTP-Redirect）がありません（ID {ProviderId}）。ログアウトの要求は受けますが、IdP へ応答を返せません。", providerId);
                }

                snapshot = new SamlIdpSnapshot(sso, certificates, now, slo);

                logger.LogInformation("SAML の IdP のメタデータを取得しました（署名用の証明書 {Count} 件、ID {ProviderId}）。", certificates.Count, providerId);
                return true;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Security.Cryptography.CryptographicException or InvalidOperationException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                logger.LogWarning("SAML の IdP のメタデータを取得できません（分類 {Type}、ID {ProviderId}）。IdP の稼働・接続先・TLS の証明書（CaCertificatePath）を確認してください。直前の内容があれば使い続けます。", ex.GetType().Name, providerId);
                return false;
            }
        }
        finally
        {
            gate.Release();
        }
    }

    // メタデータの URL が HTTP のループバック（開発用）のときだけ、SSO の URL も HTTP のループバックを許す。
    private bool IsLoopbackMetadata() => Uri.TryCreate(options.IdpMetadataUrl, UriKind.Absolute, out var uri) && uri.Scheme == "http" && uri.IsLoopback;

    public void Dispose()
    {
        http?.Dispose();
        gate.Dispose();
        SpKeys.Dispose();
        if (snapshot is not null)
        {
            foreach (var certificate in snapshot.Certificates)
            {
                certificate.Dispose();
            }
        }
    }
}
