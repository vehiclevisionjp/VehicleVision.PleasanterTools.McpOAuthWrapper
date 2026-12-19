using System.Text.RegularExpressions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// ID／パスワードモード（規約 7 の特例 1）の設定。LoginModes に Password を含めたときだけ使う。
// LDAP の項目名は Pleasanter 本体の Authentication.json と同じ（管理者が値を写せるようにするため）。
public sealed class PasswordLoginOptions
{
    public const string LocalProvider = "Local";
    public const string LdapProvider = "LDAP";
    public const string LdapLocalProvider = "LDAP+Local";

    // 検証の方法。Local（既定）／LDAP／LDAP+Local。本体の Provider と同じ意味で、空は Local。
    // LDAP+Local は LDAP を先に試し、接続できない場合を含めて失敗したらローカルへ進む（本体に合わせる）。
    public string Provider { get; set; } = LocalProvider;

    // ログイン ID に許す文字の正規表現（既定は文字・数字と . _ - @ + \）。RFC 4515 のエスケープとは別の、入口での制限。
    public string LoginIdPattern { get; set; } = DefaultLoginIdPattern;
    public const string DefaultLoginIdPattern = @"^[\p{L}\p{N}._@+\\-]{1,128}$";

    // ログイン試行の制限（MCP・API キーのログインとは別枠。15 分の窓）。値は失敗と成功前の試行の合計。
    // 接続元ごと（全 ID の合計）、ID と接続元の組ごと、ID ごと（接続元を問わない）の 3 つを、どれも超えないときだけ検証する。
    public int MaxAttemptsPerIp { get; set; } = 20;
    public int MaxAttemptsPerLoginIdAndIp { get; set; } = 5;
    public int MaxAttemptsPerLoginId { get; set; } = 20;

    public PasswordLdapOptions Ldap { get; set; } = new();

    // 2 段階目（Pleasanter に登録済みの TOTP。#239）。既定は無効。
    public PasswordTotpOptions Totp { get; set; } = new();

    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesLdap => Provider.Equals(LdapProvider, StringComparison.OrdinalIgnoreCase)
        || Provider.Equals(LdapLocalProvider, StringComparison.OrdinalIgnoreCase);
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesLocal => string.IsNullOrWhiteSpace(Provider)
        || Provider.Equals(LocalProvider, StringComparison.OrdinalIgnoreCase)
        || Provider.Equals(LdapLocalProvider, StringComparison.OrdinalIgnoreCase);
    [System.Text.Json.Serialization.JsonIgnore]
    public bool FallsBackToLocal => Provider.Equals(LdapLocalProvider, StringComparison.OrdinalIgnoreCase);

    // 実行時（利用者の入力）の照合は短く保つ。悪意のあるパターン・入力で処理を占有させないため。
    internal static readonly TimeSpan RuntimeMatchTimeout = TimeSpan.FromMilliseconds(50);

    // 起動時の検査は固定の短い文字列だけを試す。制限時間は実時間なので、負荷でスレッドが待たされても落ちないよう秒の単位にする。
    // 破局的なパターンは、この検査では一致しない短い入力のため、通っても実行時の短い制限時間で打ち切られる。
    internal static readonly TimeSpan StartupMatchTimeout = TimeSpan.FromSeconds(10);

    private (string Pattern, Regex Regex)? _runtimeRegex;

    // 設定は起動後に変わらない前提で、パターンごとに 1 回だけ作って使い回す（テストなどで値が変わったときは作り直す）。
    internal Regex LoginIdRegex
    {
        get
        {
            var cached = _runtimeRegex;
            if (cached is { } c && c.Pattern == LoginIdPattern)
            {
                return c.Regex;
            }

            var created = new Regex(LoginIdPattern, RegexOptions.CultureInvariant, RuntimeMatchTimeout);
            _runtimeRegex = (LoginIdPattern, created);
            return created;
        }
    }

    internal Regex CreateStartupLoginIdRegex() => new(LoginIdPattern, RegexOptions.CultureInvariant, StartupMatchTimeout);

    internal void Validate()
    {
        if (!UsesLdap && !UsesLocal)
        {
            throw new InvalidOperationException("PasswordLogin の Provider は Local、LDAP、LDAP+Local のいずれかを指定してください。");
        }

        Regex startup;
        try
        {
            startup = CreateStartupLoginIdRegex();
            _ = startup.IsMatch("probe");
        }
        catch (ArgumentException)
        {
            throw new InvalidOperationException("PasswordLogin の LoginIdPattern が正規表現として正しくありません。");
        }

        // 空・制御文字・過大な長さ・フィルターの特殊文字を許す緩い指定は、入口の制限が無意味になるため拒否する。
        if (!LoginIdPattern.StartsWith('^') || !LoginIdPattern.EndsWith('$') || startup.IsMatch("")
            || startup.IsMatch("a\u0000") || startup.IsMatch("a*") || startup.IsMatch("a)(b") || startup.IsMatch("a\nb"))
        {
            throw new InvalidOperationException("PasswordLogin の LoginIdPattern は ^ と $ で全体に一致させ、空・制御文字・* ( ) を許さない指定にしてください。");
        }

        if (MaxAttemptsPerIp is < 1 or > 1000 || MaxAttemptsPerLoginIdAndIp is < 1 or > 100 || MaxAttemptsPerLoginId is < 1 or > 1000)
        {
            throw new InvalidOperationException("PasswordLogin の試行制限の回数が範囲外です（接続元 1～1000、ID と接続元 1～100、ID 1～1000）。");
        }

        if (UsesLdap)
        {
            Ldap.Validate();
        }

        Totp.Validate();
    }
}

// ID／パスワードモードの 2 段階目。検証（6 桁・許容幅・再利用の拒否・利用者と接続元の試行制限）は API キーモードの Totp（#298）と同じ部品で、
// 許容幅と試行制限の値は最上位の Totp の DriftSteps・MaxAttemptsPerUser・MaxAttemptsPerIp を共有する（Totp:Enabled は API キーモード用で、ここには影響しない）。
public sealed class PasswordTotpOptions
{
    // true のときだけ、ID とパスワードの照合に成功した後に 6 桁のコードの入力画面を出す。TOTP を登録済み（有効）の利用者には必ず求める。
    public bool Enabled { get; set; }
    // TOTP を未登録の利用者の扱い。false（既定）は拒否する。true にすると、未登録の利用者だけ 2 段階目なしで通す。
    // 本体は 2 段階認証が有効な利用者が未登録だと、その場で登録させる（ラッパーは登録しないため、既定は拒否）。
    public bool AllowUnregistered { get; set; }

    internal void Validate()
    {
        if (AllowUnregistered && !Enabled)
        {
            throw new InvalidOperationException("PasswordLogin:Totp:AllowUnregistered を true にするときは PasswordLogin:Totp:Enabled も true にしてください。");
        }
    }
}

// 本体の Authentication.json と同じ項目名。実装は Novell 方式（検索用アカウントで DN を引き、見つけた DN と入力パスワードで再バインド）の 1 つだけ。
public sealed class PasswordLdapOptions
{
    // ldaps://ホスト:ポート/検索の基点の DN。ldaps は接続の最初から TLS。ldap は接続後に StartTLS を必須にする（暗号化なしでは接続しない）。
    // 本体の LDAP://… の書式をそのまま使える。
    public string LdapSearchRoot { get; set; } = "";
    // 入力された ID と突き合わせる属性。
    public string LdapSearchProperty { get; set; } = "sAMAccountName";
    // 空でなければ検索フィルター。{loginId} を、RFC 4515 でエスケープした入力に置換する。ドメイン付きの名前（UPN など）は、ここで受ける。
    // 空なら (LdapSearchProperty=入力)。本体の Novell 方式はこの項目を使わないが、ラッパーは使う（理由は設計文書）。
    public string LdapSearchPattern { get; set; } = "";
    // 検索用アカウント。空なら匿名で検索する（本体と同じ。匿名の検索を許す LDAP は少ないため、設定を推奨）。
    public string LdapSyncUser { get; set; } = "";
    public string LdapSyncPassword { get; set; } = "";
    // 次の 3 項目は、本体では ADSI（Windows）または Windows 認証だけが使う。ラッパーは受け付けるが使わない（設定されていれば起動時に警告する）。
    public string LdapLoginPattern { get; set; } = "";
    public string LdapAuthenticationType { get; set; } = "";
    public string NetBiosDomainName { get; set; } = "";

    // ラッパー独自の項目。
    // 私的な認証局の証明書（PEM または DER のファイル）。指定すると、システムの信頼に加えてこの証明書を信頼の起点にする。検証そのものは無効にできない。
    public string CaCertificatePath { get; set; } = "";
    // 接続・検索・バインド全体の上限（秒）。
    public int TimeoutSeconds { get; set; } = 10;

    internal LdapTarget Target => LdapTarget.Parse(LdapSearchRoot);

    internal void Validate()
    {
        var target = LdapTarget.TryParse(LdapSearchRoot) ?? throw new InvalidOperationException(
            "PasswordLogin:Ldap の LdapSearchRoot は ldaps://ホスト:ポート/基点の DN または ldap://ホスト:ポート/基点の DN（StartTLS を必須にします）で指定してください。");
        if (target.BaseDn.Length == 0)
        {
            throw new InvalidOperationException("PasswordLogin:Ldap の LdapSearchRoot に検索の基点の DN を含めてください。");
        }

        if (!Regex.IsMatch(LdapSearchProperty, "^[A-Za-z][A-Za-z0-9-]{0,63}$"))
        {
            throw new InvalidOperationException("PasswordLogin:Ldap の LdapSearchProperty は LDAP の属性名（英数字とハイフン）で指定してください。");
        }

        if (LdapSearchPattern.Length > 0 && (!LdapSearchPattern.Contains("{loginId}") || LdapSearchPattern.Length > 1024
            || !LdapSearchPattern.StartsWith('(') || !LdapSearchPattern.EndsWith(')')))
        {
            throw new InvalidOperationException("PasswordLogin:Ldap の LdapSearchPattern は、{loginId} を含む、括弧で囲んだ LDAP フィルターで指定してください。");
        }

        if (TimeoutSeconds is < 1 or > 120)
        {
            throw new InvalidOperationException("PasswordLogin:Ldap の TimeoutSeconds は 1～120 で設定してください。");
        }

        if (LdapSyncUser.Length > 0 && LdapSyncPassword.Length == 0)
        {
            // 空パスワードの DN 指定のバインドは、LDAP によっては匿名の成功として扱われる。
            throw new InvalidOperationException("PasswordLogin:Ldap の LdapSyncUser を指定するときは LdapSyncPassword も指定してください（空のパスワードのバインドは使いません）。");
        }

        if (CaCertificatePath.Length > 0 && !File.Exists(CaCertificatePath))
        {
            throw new InvalidOperationException("PasswordLogin:Ldap の CaCertificatePath のファイルが見つかりません。");
        }
    }

    internal IEnumerable<string> IgnoredSettings()
    {
        if (LdapLoginPattern.Length > 0)
        {
            yield return nameof(LdapLoginPattern);
        }

        if (LdapAuthenticationType.Length > 0)
        {
            yield return nameof(LdapAuthenticationType);
        }

        if (NetBiosDomainName.Length > 0)
        {
            yield return nameof(NetBiosDomainName);
        }
    }
}

// LdapSearchRoot の分解結果。
internal sealed record LdapTarget(string Host, int Port, bool ImplicitTls, string BaseDn)
{
    public static LdapTarget Parse(string value) => TryParse(value) ?? throw new InvalidOperationException("LdapSearchRoot を解釈できません。");

    public static LdapTarget? TryParse(string value)
    {
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host)
            || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
        {
            return null;
        }

        var tls = uri.Scheme.ToLowerInvariant() switch { "ldaps" => true, "ldap" => false, _ => (bool?)null };
        if (tls is null)
        {
            return null;
        }

        var dn = uri.AbsolutePath.Length > 1 ? Uri.UnescapeDataString(uri.AbsolutePath[1..]) : "";
        var port = uri.IsDefaultPort ? (tls.Value ? 636 : 389) : uri.Port;
        return new LdapTarget(uri.IdnHost, port, tls.Value, dn);
    }
}
