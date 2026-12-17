using System.Security.Claims;
using System.Security.Principal;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// Windows のログイン名を Users.LoginId へ対応付ける規則。
public enum WindowsLoginIdFormat
{
    // ドメイン名\アカウント名 をそのまま使う（Pleasanter 本体が統合 Windows 認証で LoginId に使う値と同じ。既定）。
    Exact,
    // ドメイン名を除いたアカウント名だけを使う（LoginId をドメインなしで登録している環境向け）。
    AccountName
}

// 本人確認を行う仕組み。
public enum WindowsLoginProvider
{
    // IIS 配下で動いているときは Iis、それ以外は Negotiate（既定）。
    Auto,
    // IIS の Windows 認証（スキーム名 Windows）が本人確認する。/account/windows/return にだけ Windows 認証を掛ける。
    Iis,
    // ASP.NET Core の Negotiate（Kestrel 直下。Windows は SSPI、Linux は Kerberos）が本人確認する。
    Negotiate
}

// Windows ログインモード（統合 Windows 認証。#314）の設定。LoginModes に Windows を含めたときだけ使う（既定は無効）。
// 資格情報（パスワード・チケット）はラッパーが見ない。OS／IIS が検証した認証済みのログイン名だけを受け、Users.LoginId に対応付ける。
public sealed class WindowsLoginOptions
{
    // 認可画面の「Windows アカウントで続行」を出す認証スキームの名前。
    public const string NegotiateScheme = "Negotiate";
    // IIS（同一プロセス）が登録するスキーム名（IISServerDefaults.AuthenticationScheme）。
    public const string IisScheme = "Windows";
    public const string IisEnvironmentVariable = "ASPNETCORE_IIS_PHYSICAL_PATH";
    public const string StartPath = "/account/windows/start";
    public const string ReturnPath = "/account/windows/return";

    // ログイン画面のボタンに出す名前。空なら既定の文言。
    public string DisplayName { get; set; } = "";
    public WindowsLoginProvider Provider { get; set; } = WindowsLoginProvider.Auto;
    public WindowsLoginIdFormat LoginIdFormat { get; set; } = WindowsLoginIdFormat.Exact;
    // 受け付けるドメイン名（大文字小文字を区別しない）。空なら絞らない。
    // 指定すると、ドメイン名\… の形でないログイン名と、一覧にないドメインを拒否する。
    public List<string> AllowedDomains { get; set; } = [];
    // 既定は大文字小文字を区別する完全一致。true にすると lower() 同士で比べる（大文字小文字だけが違う行が複数あれば曖昧として拒否）。
    public bool CaseInsensitive { get; set; }

    internal IdpMatchOptions Match => new() { Column = IdpMatchOptions.LoginIdColumn, CaseInsensitive = CaseInsensitive };

    // 実際に使う仕組み。Auto は、IIS 配下（ASP.NET Core Module が ASPNETCORE_IIS_PHYSICAL_PATH を設定する）なら IIS、それ以外は Negotiate。
    // IIS 配下で Negotiate を登録すると、IIS が接続の情報を持たないため要求ごとに失敗するので、自動で取り違えない。
    public WindowsLoginProvider EffectiveProvider(Func<string, string?>? environment = null)
    {
        if (Provider != WindowsLoginProvider.Auto)
        {
            return Provider;
        }

        var get = environment ?? Environment.GetEnvironmentVariable;
        return string.IsNullOrEmpty(get(IisEnvironmentVariable)) ? WindowsLoginProvider.Negotiate : WindowsLoginProvider.Iis;
    }

    public string EffectiveScheme(Func<string, string?>? environment = null)
        => EffectiveProvider(environment) == WindowsLoginProvider.Iis ? IisScheme : NegotiateScheme;

    internal void Validate()
    {
        if (DisplayName.Length > 64 || DisplayName.Any(char.IsControl))
        {
            throw new InvalidOperationException("Windows:DisplayName は 64 文字以内で、制御文字を含めないでください。");
        }

        if (!Enum.IsDefined(Provider))
        {
            throw new InvalidOperationException("Windows:Provider は Auto、Iis、Negotiate のいずれかを指定してください。");
        }

        if (!Enum.IsDefined(LoginIdFormat))
        {
            throw new InvalidOperationException("Windows:LoginIdFormat は Exact または AccountName を指定してください。");
        }

        if (AllowedDomains.Count > 50 || AllowedDomains.Any(d => string.IsNullOrWhiteSpace(d) || d.Length > 255 || d.Any(c => c <= ' ' || c is '\\' or '@')))
        {
            throw new InvalidOperationException("Windows:AllowedDomains には、ドメイン名（\\ や @ を含まない）を 50 個まで指定してください。");
        }
    }

    // 認証済みの主体から LoginId を決める。主体から取り出した値を、ASP.NET Core に依存しない規則（WindowsLoginNameRules）へ渡すだけ。
    public string? Resolve(ClaimsPrincipal? principal, out string failure)
    {
        var identity = principal?.Identity;
        var anonymousOrGuest = OperatingSystem.IsWindows() && identity is WindowsIdentity { IsAnonymous: true } or WindowsIdentity { IsGuest: true };
        return WindowsLoginNameRules.Resolve(identity?.IsAuthenticated == true, identity?.AuthenticationType, anonymousOrGuest, identity?.Name,
            AllowedDomains, LoginIdFormat, out failure);
    }
}

// ログイン名の対応規則。入出力だけの純粋な関数で、ASP.NET Core・設定・DB に依存しない（共通部品へ切り出せる形）。
public static class WindowsLoginNameRules
{
    // 信頼する認証方式。固定（Basic や Digest は資格情報を上位へ渡すため含めない）。
    private static readonly string[] TrustedAuthenticationTypes = ["Negotiate", "Kerberos", "NTLM"];

    // 信頼するのは、統合 Windows 認証の方式で認証された本人だけ。匿名・ゲスト・ほかの認証方式・名前なし・許可外ドメインは、
    // 固定の分類を返して null にする（資格情報やログイン名は分類に含めない）。
    public static string? Resolve(bool isAuthenticated, string? authenticationType, bool isAnonymousOrGuest, string? name,
        IReadOnlyCollection<string> allowedDomains, WindowsLoginIdFormat format, out string failure)
    {
        failure = "";
        if (!isAuthenticated)
        {
            failure = "認証されていない";
            return null;
        }

        if (authenticationType is null || !TrustedAuthenticationTypes.Contains(authenticationType, StringComparer.OrdinalIgnoreCase))
        {
            failure = "信頼しない認証方式";
            return null;
        }

        if (isAnonymousOrGuest)
        {
            failure = "匿名またはゲスト";
            return null;
        }

        if (string.IsNullOrWhiteSpace(name) || name.Length > 512 || name.Any(char.IsControl))
        {
            failure = "ログイン名が空または不正";
            return null;
        }

        var split = name.IndexOf('\\');
        var domain = split > 0 ? name[..split] : null;
        var account = split >= 0 ? name[(split + 1)..] : name;
        if (account.Length == 0)
        {
            failure = "ログイン名が空または不正";
            return null;
        }

        if (allowedDomains.Count > 0 && (domain is null || !allowedDomains.Contains(domain, StringComparer.OrdinalIgnoreCase)))
        {
            failure = "許可外のドメイン";
            return null;
        }

        return format == WindowsLoginIdFormat.AccountName ? account : name;
    }
}
