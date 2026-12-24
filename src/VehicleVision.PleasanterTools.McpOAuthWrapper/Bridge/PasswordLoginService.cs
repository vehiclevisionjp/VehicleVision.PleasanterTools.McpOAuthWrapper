using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using VehicleVision.PleasanterTools.Core.Ldap;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public enum PasswordLoginStatus
{
    Success,
    // 誤パスワード・存在しない・接続できない・無効・ロック・利用期限・API 禁止・Users に行がない（利用者には区別しない）。
    Failed,
    // 認証は通ったが、本体のパスワード期限が切れている（変更は Pleasanter の画面で行う）。
    PasswordExpired
}

// Reason と Route は内部ログ用の分類で、ID・パスワード・ハッシュは含めない。
public sealed record PasswordLoginResult(PasswordLoginStatus Status, PleasanterUser? User, string Route, string Reason);

// ID／パスワードモードの検証。パスワードは引数としてだけ受け、検証の直後に参照を手放す（フィールドに保持しない）。
public sealed class PasswordLoginService(BridgeOptions options, IPleasanterCredentialStore credentials, IPleasanterUserStore users,
    ILdapAuthenticator? ldap, ILogger<PasswordLoginService>? logger = null)
{
    private readonly PasswordLoginOptions _settings = options.PasswordLogin;

    public const int MaxPasswordLength = 1024;

    // 本体と同じ方式のハッシュ（UTF-8 の SHA-512、16 進小文字、ソルトなし）。
    public static string Hash(string password) => Convert.ToHexStringLower(SHA512.HashData(Encoding.UTF8.GetBytes(password)));

    // 入口の確認（空・過大・許可文字外を拒否）。
    // 照合が時間切れになった場合は、例外を漏らさず拒否する（ログイン失敗と同じ見せ方。ID の値はログに出さない）。
    public bool IsAcceptableInput(string? loginId, string? password)
    {
        if (string.IsNullOrEmpty(loginId) || string.IsNullOrEmpty(password) || password.Length > MaxPasswordLength || loginId.Any(char.IsControl))
        {
            return false;
        }

        try
        {
            return _settings.LoginIdRegex.IsMatch(loginId);
        }
        catch (RegexMatchTimeoutException)
        {
            logger?.LogWarning("ログイン ID の照合が制限時間を超えたため、入力を拒否しました（分類: 照合の時間切れ）。");
            return false;
        }
    }

    public async Task<PasswordLoginResult> AuthenticateAsync(string loginId, string password, CancellationToken cancellationToken)
    {
        if (!IsAcceptableInput(loginId, password))
        {
            return new(PasswordLoginStatus.Failed, null, "-", "入力が不正");
        }

        if (_settings.UsesLdap)
        {
            var outcome = ldap is null ? LdapOutcome.Unavailable : await ldap.AuthenticateAsync(loginId, password, cancellationToken);
            if (outcome == LdapOutcome.Authenticated)
            {
                // LDAP の成功だけでは通さない。Users に有効な行があることを、ラッパー自身が確認する。
                var credential = await credentials.FindByLoginIdAsync(options.TenantId, loginId, readPassword: false, cancellationToken);
                if (credential is null)
                {
                    return new(PasswordLoginStatus.Failed, null, "LDAP", "LDAP 認証は成功したが Users に行がない（または曖昧）");
                }

                return await CheckUserAsync(credential, "LDAP", cancellationToken);
            }

            if (!_settings.FallsBackToLocal)
            {
                return new(PasswordLoginStatus.Failed, null, "LDAP", outcome == LdapOutcome.Unavailable ? "LDAP を検証できない" : "LDAP の認証に失敗");
            }
        }

        var local = await credentials.FindByLoginIdAsync(options.TenantId, loginId, readPassword: true, cancellationToken);
        // 存在しない・Password が空の行でも同じハッシュ計算をして、応答の時間差を小さくする。
        var computed = Hash(password);
        var stored = (local?.PasswordHash ?? "").Trim().ToLowerInvariant();
        var matches = CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(computed.PadRight(128)), Encoding.ASCII.GetBytes(stored.PadRight(128)));
        if (local is null || stored.Length == 0 || !matches)
        {
            var reason = local is null ? "ローカル: Users に行がない" : stored.Length == 0 ? "ローカル: Password が空の行" : "ローカル: パスワード不一致";
            return new(PasswordLoginStatus.Failed, null, "Local", reason);
        }

        return await CheckUserAsync(local, "Local", cancellationToken);
    }

    private async Task<PasswordLoginResult> CheckUserAsync(PasswordCredential credential, string route, CancellationToken cancellationToken)
    {
        // 状態は通常の読み取り（API キーモードと同じ列）で読み直す。本体の失敗回数・最終ログインは更新しない。
        var user = await users.FindByIdAsync(credential.TenantId, credential.UserId, cancellationToken);
        if (user is null || !string.Equals(user.LoginId, credential.LoginId, StringComparison.Ordinal))
        {
            return new(PasswordLoginStatus.Failed, null, route, "Users を読み直せない");
        }

        if (!user.CanUseApi(options.DatabaseNow))
        {
            return new(PasswordLoginStatus.Failed, null, route, "無効・ロック・利用期限のいずれか");
        }

        if (credential.ApiDisabled)
        {
            return new(PasswordLoginStatus.Failed, null, route, "利用者の API 禁止");
        }

        if (credential.PasswordExpired(options.DatabaseNow))
        {
            return new(PasswordLoginStatus.PasswordExpired, null, route, "パスワード期限切れ");
        }

        return new(PasswordLoginStatus.Success, user, route, "成功");
    }
}
