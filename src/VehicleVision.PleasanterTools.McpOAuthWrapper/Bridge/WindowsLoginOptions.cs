using System.Security.Claims;
using System.Security.Principal;
using CoreSecurity = VehicleVision.PleasanterTools.Core.Security;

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
    // ドメイン名の別名・UPN での照合（#461）。キーは本人確認が返すドメイン名（ドメイン名\アカウント名 の前半）または
    // Kerberos のレルム（アカウント名@レルム の後半。どちらも大文字小文字を区別しない）、値は {account} を含む追加の LoginId の形。
    // 既定は空で、追加の照合をしない。今までの LoginId と追加の形を通して、Users の 1 人に決まらなければ拒否する。
    public Dictionary<string, List<string>> LoginIdAliases { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public const string AccountPlaceholder = "{account}";
    // 2 段階目（Pleasanter 登録済みの TOTP）。既定は無効。
    public WindowsTotpOptions Totp { get; set; } = new();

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

        if (LoginIdAliases.Count > 50 || LoginIdAliases.Keys.Any(d => string.IsNullOrWhiteSpace(d) || d.Length > 255 || d.Any(c => c <= ' ' || c is '\\' or '@')))
        {
            throw new InvalidOperationException("Windows:LoginIdAliases のキーには、ドメイン名またはレルム（\\ や @ を含まない）を 50 個まで指定してください。");
        }

        if (LoginIdAliases.Values.Any(forms => forms.Count is < 1 or > 10 || forms.Any(form => !IsAliasForm(form))))
        {
            throw new InvalidOperationException("Windows:LoginIdAliases の値は、{account} を 1 回だけ含む 256 文字以内の形を 1～10 個の配列で指定してください（前後の空白、制御文字、ほかの波括弧は使えません）。");
        }
    }

    private static bool IsAliasForm(string? form)
    {
        if (string.IsNullOrEmpty(form) || form.Length > 256 || form != form.Trim() || form.Any(char.IsControl))
        {
            return false;
        }

        var at = form.IndexOf(AccountPlaceholder, StringComparison.Ordinal);
        return at >= 0 && !form.Remove(at, AccountPlaceholder.Length).Any(c => c is '{' or '}');
    }

    // 追加の照合の候補（#461）。name は、Resolve で受け付けた認証済みのログイン名だけを渡す。
    // ドメイン名\アカウント名 または アカウント名@レルム の形で、ドメインが LoginIdAliases にあるときだけ、その形を展開する。
    public IReadOnlyList<string> AliasLoginIds(string? name)
    {
        if (LoginIdAliases.Count == 0 || string.IsNullOrEmpty(name))
        {
            return [];
        }

        string domain;
        string account;
        var slash = name.IndexOf('\\');
        var at = name.LastIndexOf('@');
        if (slash > 0)
        {
            (domain, account) = (name[..slash], name[(slash + 1)..]);
        }
        else if (slash < 0 && at > 0)
        {
            (domain, account) = (name[(at + 1)..], name[..at]);
        }
        else
        {
            return [];
        }

        // 区切りがさらに含まれる名前は、展開すると別の人を指し得るので扱わない。
        if (account.Length == 0 || account.Any(c => c is '\\' or '@'))
        {
            return [];
        }

        return LoginIdAliases
            .Where(alias => string.Equals(alias.Key, domain, StringComparison.OrdinalIgnoreCase))
            .SelectMany(alias => alias.Value)
            .Select(form => form.Replace(AccountPlaceholder, account, StringComparison.Ordinal))
            .ToList();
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

// Windows ログインモードの 2 段階目。検証と試行制限は API キーモードの Totp（#298）と同じ部品で、
// 許容幅と試行制限の値は最上位の Totp の DriftSteps・MaxAttemptsPerUser・MaxAttemptsPerIp を共有する。
public sealed class WindowsTotpOptions
{
    // true のときだけ、Windows の本人確認の後に 6 桁のコードの入力画面を出す。TOTP を登録済みの利用者には必ず求める。
    public bool Enabled { get; set; }
    // TOTP を未登録の利用者の扱い。false（既定）は拒否する。true にすると、未登録の利用者だけ 2 段階目なしで通す。
    public bool AllowUnregistered { get; set; }
}

// ログイン名の対応規則。判定は共通部品 Core.Security の WindowsLoginResolver（#316）に任せる。
// ここは、入力の形（ASP.NET Core に依存しない値）と、失敗の理由（Core の固定の英語コード）から既存の分類への写しだけを持つ。
public static class WindowsLoginNameRules
{
    // 信頼する認証方式は Core の既定（Negotiate・Kerberos・NTLM）をそのまま使う。固定（Basic や Digest は資格情報を上位へ渡すため含めない）。
    // 信頼するのは、統合 Windows 認証の方式で認証された本人だけ。匿名・ゲスト・ほかの認証方式・名前なし・許可外ドメインは、
    // 固定の分類を返して null にする（資格情報やログイン名は分類に含めない）。
    public static string? Resolve(bool isAuthenticated, string? authenticationType, bool isAnonymousOrGuest, string? name,
        IReadOnlyCollection<string> allowedDomains, WindowsLoginIdFormat format, out string failure)
    {
        var result = CoreSecurity.WindowsLoginResolver.Resolve(
            new CoreSecurity.WindowsLoginIdentity(isAuthenticated, authenticationType, name, isAnonymousOrGuest),
            new CoreSecurity.WindowsLoginOptions
            {
                AllowedDomains = [.. allowedDomains],
                LoginIdFormat = format == WindowsLoginIdFormat.AccountName
                    ? CoreSecurity.WindowsLoginIdFormat.AccountName
                    : CoreSecurity.WindowsLoginIdFormat.Exact
            });
        failure = result.Succeeded ? "" : FailureClassification(result.Reason);
        return result.LoginId;
    }

    // Core の理由のコードから、監査・ログ・画面に出る既存の分類への写し。未知のコードは、安全側（認証されていない）として扱う。
    internal static string FailureClassification(string? reason) => reason switch
    {
        CoreSecurity.WindowsLoginResolver.NotAuthenticatedReason => "認証されていない",
        CoreSecurity.WindowsLoginResolver.AuthTypeNotAllowedReason => "信頼しない認証方式",
        CoreSecurity.WindowsLoginResolver.AnonymousReason => "匿名またはゲスト",
        CoreSecurity.WindowsLoginResolver.NameEmptyReason => "ログイン名が空または不正",
        CoreSecurity.WindowsLoginResolver.DomainNotAllowedReason => "許可外のドメイン",
        _ => "認証されていない"
    };
}
