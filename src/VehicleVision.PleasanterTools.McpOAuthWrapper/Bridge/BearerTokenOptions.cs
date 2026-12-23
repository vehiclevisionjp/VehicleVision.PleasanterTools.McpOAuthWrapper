using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// 外部の IdP が発行したアクセストークンを /mcp で直接受ける方式（#431。姉妹製品の McpServer の BearerToken 相当）。
// 既定は無効。有効にすると、組み込みの OAuth（認可画面・/connect・クライアント登録）は組み込まず、併用できない。
public sealed partial class BearerTokenOptions
{
    public bool Enabled { get; set; }
    // IdP の発行者の URL（{Authority}/.well-known/openid-configuration から発行者と署名鍵を取得する）。HTTPS のみ。
    public string Authority { get; set; } = "";
    // このラッパーを指す audience（IdP に登録した API の識別子）。別の API 向けのトークンを流用させないため必須。
    public string Audience { get; set; } = "";
    // Users と対応付けるアクセストークンのクレーム名。既定は McpServer と同じ preferred_username。1 つだけ、重複なく含まれることを要求する。
    public string ClaimName { get; set; } = "preferred_username";
    public IdpMatchOptions Match { get; set; } = new();
    // ClaimName が email のとき、email_verified が true であることを要求する（既定 true）。
    public bool RequireEmailVerified { get; set; } = true;
    // アクセストークンのクレームによる許可・拒否（IdP 連携の AttributeAccess と同じ規則）。
    public IdpAttributeAccessOptions AttributeAccess { get; set; } = new();
    // 保護リソースのメタデータに載せるスコープ。空なら RequiredScopes を載せる。
    public List<string> Scopes { get; set; } = [];
    // すべて含まれることを要求するスコープ（scope・scp クレーム）。空なら追加の制限なし。
    public List<string> RequiredScopes { get; set; } = [];
    public int TimeoutSeconds { get; set; } = 10;
    public int ClockSkewSeconds { get; set; } = 60;
    public int AutomaticRefreshMinutes { get; set; } = 60;
    public int MinimumRefreshMinutes { get; set; } = 1;
    // 私的な認証局の証明書（PEM）。扱いは Oidc:CaCertificatePath と同じ。
    public string CaCertificatePath { get; set; } = "";

    [GeneratedRegex(@"^[\x21\x23-\x5B\x5D-\x7E]+$", RegexOptions.CultureInvariant)]
    private static partial Regex ScopeToken();

    [GeneratedRegex(@"^[A-Za-z0-9_.:/-]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex ClaimPattern();

    internal IReadOnlyList<string> PublishedScopes => Scopes.Count > 0 ? Scopes : RequiredScopes;

    internal void Validate(bool allowHttp)
    {
        if (!Uri.TryCreate(Authority, UriKind.Absolute, out var authority) || !string.IsNullOrEmpty(authority.UserInfo)
            || !string.IsNullOrEmpty(authority.Query) || !string.IsNullOrEmpty(authority.Fragment)
            || (authority.Scheme != "https" && !(allowHttp && authority.Scheme == "http" && authority.IsLoopback)))
        {
            throw new InvalidOperationException("BearerToken:Authority は HTTPS の IdP の発行者 URL（クエリ・フラグメントなし）を指定してください。HTTP はローカル開発専用です。");
        }

        if (Audience.Length is < 1 or > 512 || Audience.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            throw new InvalidOperationException("BearerToken:Audience を 1～512 文字（空白・制御文字なし）で指定してください。");
        }

        if (!ClaimPattern().IsMatch(ClaimName))
        {
            throw new InvalidOperationException("BearerToken:ClaimName にクレーム名（英数字と . _ : / -）を指定してください。");
        }

        if (Scopes.Concat(RequiredScopes).Any(s => !ScopeToken().IsMatch(s)))
        {
            throw new InvalidOperationException("BearerToken:Scopes・RequiredScopes に使えない文字があります（RFC 6749 のスコープ名）。");
        }

        if (TimeoutSeconds is < 1 or > 60 || ClockSkewSeconds is < 0 or > 300 || AutomaticRefreshMinutes is < 5 or > 1440 || MinimumRefreshMinutes is < 1 or > 60)
        {
            throw new InvalidOperationException("BearerToken の TimeoutSeconds（1～60）・ClockSkewSeconds（0～300）・AutomaticRefreshMinutes（5～1440）・MinimumRefreshMinutes（1～60）が範囲外です。");
        }

        if (CaCertificatePath.Length > 0 && !File.Exists(CaCertificatePath))
        {
            throw new InvalidOperationException("BearerToken の CaCertificatePath のファイルが見つかりません。");
        }

        Match.Validate("BearerToken:Match");
        AttributeAccess.Validate("BearerToken:AttributeAccess", ClaimPattern(), "email");
    }

    // 組み込みの OAuth のための設定が残っていると、効かないまま「制限しているつもり」になるため、併用は起動を拒否する。
    internal static void ValidateExclusive(BridgeOptions options)
    {
        var found = new List<string>();
        void Add(bool used, string name)
        {
            if (used)
            {
                found.Add(name);
            }
        }

        Add(options.LoginModes.Count > 0, "LoginModes");
        Add(options.Clients.Count > 0, "Clients");
        Add(options.AllowDynamicClientRegistration, "AllowDynamicClientRegistration");
        Add(options.AllowedRedirectUris.Count > 0, "AllowedRedirectUris");
        Add(options.Oidc.IsConfigured, "Oidc");
        Add(options.Saml.IsConfigured, "Saml");
        Add(options.IdentityProviders.Count > 0, "IdentityProviders");
        Add(options.Totp.Enabled || options.PasswordLogin.Totp.Enabled, "Totp");
        Add(options.Admin.Enabled, "Admin");
        Add(options.DirectApiKey.Enabled, "DirectApiKey:Enabled");
        Add(options.AutoIssueApiKey.Enabled, "AutoIssueApiKey");
        Add(options.PleasanterSession.AllowCreateApiKey, "PleasanterSession:AllowCreateApiKey");
        if (found.Count > 0)
        {
            throw new InvalidOperationException("BearerToken:Enabled は、組み込みの OAuth と併用できません。次の設定を削除してください: " + string.Join("、", found));
        }
    }
}

/// <summary>BearerToken の設定の生の値の検査。綴りの違う項目や型の誤りで、制限が緩い側へ倒れないようにする。値はメッセージに含めない。</summary>
public static class BearerTokenConfigCheck
{
    private static readonly IReadOnlyDictionary<string, ConfigKind> Keys = ConfigShape.Keys(
        ("Enabled", ConfigKind.Bool), ("Authority", ConfigKind.Text), ("Audience", ConfigKind.Text), ("ClaimName", ConfigKind.Text),
        ("Match", ConfigKind.Section), ("RequireEmailVerified", ConfigKind.Bool), ("AttributeAccess", ConfigKind.Section),
        ("Scopes", ConfigKind.List), ("RequiredScopes", ConfigKind.List), ("TimeoutSeconds", ConfigKind.Int),
        ("ClockSkewSeconds", ConfigKind.Int), ("AutomaticRefreshMinutes", ConfigKind.Int), ("MinimumRefreshMinutes", ConfigKind.Int),
        ("CaCertificatePath", ConfigKind.Text));

    private static readonly IReadOnlyDictionary<string, ConfigKind> MatchKeys = ConfigShape.Keys(
        ("Column", ConfigKind.Text), ("CaseInsensitive", ConfigKind.Bool), ("StripEmailDomain", ConfigKind.Bool),
        ("ValuePrefix", ConfigKind.Text), ("AllowSharedColumn", ConfigKind.Bool));

    public static void Validate(IConfiguration general)
    {
        var section = general.GetSection("BearerToken");
        var problems = new List<string>(IdpAttributeAccessConfigCheck.Problems(section, "BearerToken"));
        ConfigShape.Check(section, Keys, problems);
        ConfigShape.Check(section.GetSection("Match"), MatchKeys, problems);
        ConfigShape.Throw("BearerToken", problems);
    }
}
