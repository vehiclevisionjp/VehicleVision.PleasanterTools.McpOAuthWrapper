using System.Text.RegularExpressions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// IdP の結果（OIDC のクレーム・SAML の NameID）から Users の行を 1 件に決めるための共通設定。
// Pleasanter 本体の SAML は NameID を Users.LoginId と照合する（属性に ScimExternalId の対応があればそれを先に引く）。
// ラッパーも同じ 2 つの列だけを選べるようにし、利用者の自動作成はしない。曖昧（複数一致）は拒否する。
public sealed class IdpMatchOptions
{
    public const string LoginIdColumn = "LoginId";
    public const string ScimExternalIdColumn = "ScimExternalId";

    // 照合する Users の列。LoginId（既定）または ScimExternalId。
    public string Column { get; set; } = LoginIdColumn;
    // 既定は大文字小文字を区別する完全一致（PostgreSQL の照合順序に合わせた、安全側）。true にすると lower() 同士で比べる。
    // 大文字小文字だけが違う行が複数あれば、どちらの場合も曖昧として拒否する。
    public bool CaseInsensitive { get; set; }
    // 値がメールアドレス形式のとき、@ より前だけを使う（user@example.com → user）。既定は無効。
    // ドメインを捨てるため、別ドメインの同名の利用者と区別できない。IdP が単一の組織のものである場合にだけ使う。
    public bool StripEmailDomain { get; set; }
    // 照合する値の先頭に付ける接頭辞（例 corp-a:）。IdP の値（StripEmailDomain の後）へ付けた「接頭辞 + 値」を Users の列と照合し、接頭辞のない値は照合しない。
    // 複数の IdP（IdentityProviders）が同じ列で照合するとき、別の IdP の同じ値の人と取り違えないための名前空間。既定は空（接頭辞なし）。
    public string ValuePrefix { get; set; } = "";
    // 複数の IdP が同じ列で照合するのを、接頭辞なしで許す明示の同意。既定 false。
    // 同じ列を使うすべての IdP が true のときだけ成り立つ（IdP 同士が同じ名前空間の値を返すと、管理者が確かめた場合に限る。例: 新旧の IdP の併用）。
    public bool AllowSharedColumn { get; set; }

    // 対応表（UserMappings）を使うときは、列の照合の設定を書けない。
    internal bool IsDefault => Column.Equals(LoginIdColumn, StringComparison.Ordinal) && !CaseInsensitive && !StripEmailDomain
        && ValuePrefix.Length == 0 && !AllowSharedColumn;

    internal const int MaxMappingKeyLength = 512;

    // 対応表（IdP の識別子 → Users の UserId。#430）の検査。識別子は個人の値になり得るため、メッセージに含めない。
    internal static void ValidateMappings(string prefix, IReadOnlyDictionary<string, int> mappings, IdpMatchOptions match)
    {
        if (mappings.Count == 0)
        {
            return;
        }

        if (!match.IsDefault)
        {
            throw new InvalidOperationException($"{prefix}:UserMappings（対応表）と {prefix}:Match（列の照合）は併用できません。どちらか一方にしてください。");
        }

        if (mappings.Any(p => string.IsNullOrWhiteSpace(p.Key) || p.Key != p.Key.Trim() || p.Key.Length > MaxMappingKeyLength
            || p.Key.Any(char.IsControl) || p.Value <= 0))
        {
            throw new InvalidOperationException($"{prefix}:UserMappings には、前後に空白のない {MaxMappingKeyLength} 文字以内の識別子と、正の整数の UserId を指定してください。");
        }
    }

    internal void Validate(string prefix)
    {
        if (!Column.Equals(LoginIdColumn, StringComparison.Ordinal) && !Column.Equals(ScimExternalIdColumn, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"{prefix}:Column は LoginId または ScimExternalId を指定してください。");
        }

        if (ValuePrefix.Length > 64 || ValuePrefix.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            throw new InvalidOperationException($"{prefix}:ValuePrefix は 64 文字以内で、空白・制御文字を含めないでください。");
        }

        if (AllowSharedColumn && ValuePrefix.Length > 0)
        {
            throw new InvalidOperationException($"{prefix}:AllowSharedColumn と ValuePrefix は同時に指定できません（接頭辞で分けるか、同じ値の空間を共有するかのどちらかです）。");
        }
    }
}

// OIDC（認可コード + PKCE）の IdP 連携の設定。LoginModes に Oidc を含めたときだけ使う（既定は無効）。
public sealed partial class OidcLoginOptions
{
    // IdP の発行者の URL（OpenID Connect Discovery の基点。{Authority}/.well-known/openid-configuration を取得する）。HTTPS のみ。
    public string Authority { get; set; } = "";
    public string ClientId { get; set; } = "";
    // 機密クライアントのシークレット。設定ファイルに書かず、環境変数 MCP_GENERAL_Oidc__ClientSecret で渡す。
    // 空なら公開クライアント（PKCE だけ）として動く。
    public string ClientSecret { get; set; } = "";
    // openid に加えて要求するスコープ（例 profile、email）。openid は常に要求する。
    public List<string> Scopes { get; set; } = [];
    // Users と対応付けるクレーム（ID トークンの中の名前）。既定は sub。1 つだけ、重複なく含まれることを要求する。
    public string MatchClaim { get; set; } = "sub";
    public IdpMatchOptions Match { get; set; } = new();
    // IdP の識別子（MatchClaim の値）から Users の UserId への対応表（#430）。1 件でもあれば、列の照合（Match）の代わりにこの表だけを使う。
    // 識別子は大文字小文字を区別する完全一致。設定名は McpServer の OAuth.ExternalLogins[].UserMappings と同じ。
    public Dictionary<string, int> UserMappings { get; set; } = new(StringComparer.Ordinal);
    // MatchClaim が email のとき、email_verified が true であることを要求する（既定 true）。
    public bool RequireEmailVerified { get; set; } = true;
    // ID トークンのクレームによる許可・拒否（#242）。この IdP の規則だけが、この IdP の応答に当たる。既定は規則なし（現状と同じ）。
    public IdpAttributeAccessOptions AttributeAccess { get; set; } = new();
    // ログイン画面のボタンに出す名前。空なら既定の文言。
    public string DisplayName { get; set; } = "";
    // IdP との通信（メタデータ・鍵・トークン）のタイムアウト（秒）。
    public int TimeoutSeconds { get; set; } = 10;
    // ID トークンの時刻の許容差（秒）。
    public int ClockSkewSeconds { get; set; } = 60;
    // メタデータ（署名鍵を含む）を自動で取り直す間隔（分）。鍵のローテーションで未知の鍵 ID の署名が来たときは、この間隔を待たずに
    // 取り直す。ただし取り直しは MinimumRefreshMinutes（分）に 1 回までに制限する（偽の鍵 ID による IdP への負荷・SSRF 的な連打を防ぐ）。
    public int AutomaticRefreshMinutes { get; set; } = 60;
    public int MinimumRefreshMinutes { get; set; } = 1;
    // 私的な認証局の証明書（PEM。企業内の IdP の TLS 証明書を検証するため）。指定すると、システムの信頼に加えてこの証明書を信頼の起点にする。
    // 証明書の検証そのものは無効にできず、ホスト名の一致は常に必須。
    public string CaCertificatePath { get; set; } = "";
    // true なら IdP へ prompt=login を付け、IdP のセッションがあっても再認証させる。
    public bool ForceReauthentication { get; set; }
    // true なら、認可要求に max_age=0 を付け、ID トークンの auth_time が、このラッパーが認可要求を出した時刻（から ClockSkewSeconds を引いた時刻）より
    // 後であることを求める（古い認証をそのまま返す IdP を拒否する。#345）。ForceReauthentication が true であることが前提。既定は無効（検証せず、認可要求も変えない）。
    // 実在の IdP が再認証を守って auth_time を返すかは未確認のため、返さない IdP では、有効にするとログインできなくなる。
    public bool RequireRecentAuthentication { get; set; }

    internal const string Scheme = "WrapperOidc";
    internal const string CallbackPath = "/account/oidc/callback";

    [GeneratedRegex(@"^[\x21\x23-\x5B\x5D-\x7E]+$", RegexOptions.CultureInvariant)]
    private static partial Regex ScopeToken();

    [GeneratedRegex(@"^[A-Za-z0-9_.:/-]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex ClaimName();

    internal string[] RequestedScopes => ["openid", .. Scopes.Where(s => s != "openid")];

    internal string NormalizedAuthority => Authority.TrimEnd('/');

    // 旧来の単一の Oidc セクションが使われているか（IdentityProviders と併用するとき、空のままなら使わない）。
    internal bool IsConfigured => Authority.Length > 0 || ClientId.Length > 0 || ClientSecret.Length > 0;

    internal void Validate(bool allowHttp)
    {
        if (!Uri.TryCreate(Authority, UriKind.Absolute, out var authority) || !string.IsNullOrEmpty(authority.UserInfo)
            || !string.IsNullOrEmpty(authority.Query) || !string.IsNullOrEmpty(authority.Fragment)
            || (authority.Scheme != "https" && !(allowHttp && authority.Scheme == "http" && authority.IsLoopback)))
        {
            throw new InvalidOperationException("Oidc:Authority は HTTPS の IdP の発行者 URL（クエリ・フラグメントなし）を指定してください。HTTP はローカル開発専用です。");
        }

        if (ClientId.Length is < 1 or > 256 || ClientId.Any(char.IsControl) || ClientId.Any(char.IsWhiteSpace))
        {
            throw new InvalidOperationException("Oidc:ClientId を 1～256 文字（空白・制御文字なし）で指定してください。");
        }

        if (ClientSecret.Length > 1024 || ClientSecret.Any(char.IsControl))
        {
            throw new InvalidOperationException("Oidc:ClientSecret が不正です。");
        }

        if (Scopes.Any(s => !ScopeToken().IsMatch(s)))
        {
            throw new InvalidOperationException("Oidc:Scopes に使えない文字があります（RFC 6749 のスコープ名）。");
        }

        if (!ClaimName().IsMatch(MatchClaim))
        {
            throw new InvalidOperationException("Oidc:MatchClaim にクレーム名（英数字と . _ : / -）を指定してください。");
        }

        if (DisplayName.Length > 64 || DisplayName.Any(char.IsControl))
        {
            throw new InvalidOperationException("Oidc:DisplayName は 64 文字以内で、制御文字を含めないでください。");
        }

        if (TimeoutSeconds is < 1 or > 60 || ClockSkewSeconds is < 0 or > 300 || AutomaticRefreshMinutes is < 5 or > 1440 || MinimumRefreshMinutes is < 1 or > 60)
        {
            throw new InvalidOperationException("Oidc の TimeoutSeconds（1～60）・ClockSkewSeconds（0～300）・AutomaticRefreshMinutes（5～1440）・MinimumRefreshMinutes（1～60）が範囲外です。");
        }

        if (CaCertificatePath.Length > 0 && !File.Exists(CaCertificatePath))
        {
            throw new InvalidOperationException("Oidc の CaCertificatePath のファイルが見つかりません。");
        }

        if (RequireRecentAuthentication && !ForceReauthentication)
        {
            throw new InvalidOperationException("Oidc:RequireRecentAuthentication を使うには Oidc:ForceReauthentication を true にしてください（prompt=login を送らないと、IdP は正当に既存のセッションを再利用するため、常に拒否されます）。");
        }

        Match.Validate("Oidc:Match");
        IdpMatchOptions.ValidateMappings("Oidc", UserMappings, Match);
        AttributeAccess.Validate("Oidc:AttributeAccess", ClaimName(), "email");
    }
}
