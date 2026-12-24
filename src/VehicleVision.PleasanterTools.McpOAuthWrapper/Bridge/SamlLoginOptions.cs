using System.Text.RegularExpressions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// SAML 連携ログインモード（SAML 2.0 の Web ブラウザー SSO。#255）の設定。LoginModes に Saml を含めたときだけ使う（既定は無効）。
// パスワードは扱わない。IdP が署名したアサーションの NameID（または指定した属性）を Users.LoginId（または ScimExternalId）へ対応付ける。
public sealed partial class SamlLoginOptions
{
    public const string StartPath = "/account/saml";
    public const string AcsPath = "/account/saml/acs";
    public const string MetadataPath = "/account/saml/metadata";
    public const string CompletePath = "/account/saml/complete";
    public const string SloPath = "/account/saml/slo";

    // このラッパー（SP）の EntityID。空なら、SP のメタデータの URL（{Issuer}account/saml/metadata）を使う。IdP に登録した値と合わせる。
    public string EntityId { get; set; } = "";
    // IdP の EntityID（応答とアサーションの Issuer と完全一致させる）。
    public string IdpEntityId { get; set; } = "";
    // IdP の SSO の URL（HTTP-Redirect）。HTTPS のみ。IdpMetadataUrl を使わないときに指定する。
    public string SingleSignOnUrl { get; set; } = "";
    // IdP の署名用の公開証明書（PEM または CER のファイル）。複数並べると、どれかで検証できればよい（世代交代・併用のため）。
    // IdpMetadataUrl を使わないときに指定する。有効期間内のものだけを検証に使い、1 つも有効でなければ起動しない。
    public List<string> SigningCertificatePaths { get; set; } = [];
    // IdP のメタデータの URL（HTTPS のみ）。指定すると、SSO の URL と署名用の証明書をここから取得して自動で更新する。
    // SingleSignOnUrl・SigningCertificatePaths とは同時に指定できない。
    public string IdpMetadataUrl { get; set; } = "";
    // 空なら NameID。属性の名前（Attribute の Name）を指定すると、その属性を使う。1 つだけ、重複なく含まれることを要求する。
    public string MatchAttribute { get; set; } = "";
    public IdpMatchOptions Match { get; set; } = new();
    // IdP の識別子（NameID または MatchAttribute の値）から Users の UserId への対応表（#430）。扱いは Oidc:UserMappings と同じ。
    public Dictionary<string, int> UserMappings { get; set; } = new(StringComparer.Ordinal);
    // アサーションの属性による許可・拒否（#242）。この IdP の規則だけが、この IdP の応答に当たる。既定は規則なし（現状と同じ）。
    public IdpAttributeAccessOptions AttributeAccess { get; set; } = new();
    // ログイン画面のボタンに出す名前。空なら既定の文言。
    public string DisplayName { get; set; } = "";
    // アサーションの時刻（NotBefore／NotOnOrAfter）の許容差（秒）。
    public int ClockSkewSeconds { get; set; } = 60;
    // IdP のメタデータ取得のタイムアウト（秒）。
    public int TimeoutSeconds { get; set; } = 10;
    // メタデータを自動で取り直す間隔（分）。署名の検証に失敗したときは、この間隔を待たずに 1 回取り直して再検証する
    // （IdP の署名鍵の世代交代の直後に通すため）。ただし取り直しは MinimumRefreshMinutes（分）に 1 回までに制限する。
    public int AutomaticRefreshMinutes { get; set; } = 1440;
    public int MinimumRefreshMinutes { get; set; } = 5;
    // 私的な認証局の証明書（PEM）。IdP のメタデータを取得する TLS の検証に、システムの信頼に加えて使う。検証そのものは無効にできない。
    public string CaCertificatePath { get; set; } = "";
    // true なら AuthnRequest に ForceAuthn を付け、IdP のセッションがあっても再認証させる。
    public bool ForceReauthentication { get; set; }
    // true なら、応答の AuthnStatement の AuthnInstant が、このラッパーが AuthnRequest を発行した時刻（から ClockSkewSeconds を引いた時刻）より後であることを求める
    // （古い認証をそのまま返す IdP を拒否する。#332）。ForceReauthentication が true であることが前提。既定は無効（検証しない）。
    // 実在の IdP が ForceAuthn をどう扱うかは未確認のため、IdP が ForceAuthn を無視する場合は、有効にするとログインできなくなる。
    public bool RequireRecentAuthentication { get; set; }

    // true なら、IdP の画面から直接始まった応答（InResponseTo の無い Response。IdP 起点）へ、「MCP クライアントから接続を始める」案内ページを返す（#465）。
    // ログイン・セッション作成・トークン発行はしない。既定は無効（従来どおりの拒否の応答）。
    public bool ShowGuideForUnsolicitedResponse { get; set; }

    // AuthnRequest に署名するか（#463）。既定は署名しない。true にするときは SigningCertificatePath（この製品の秘密鍵付きの PFX）が要る。
    public bool SignAuthnRequest { get; set; }
    public string SigningCertificatePath { get; set; } = "";
    // PFX のパスワードは設定ファイルに書かず、環境変数 MCP_GENERAL_Saml__SigningCertificatePassword で渡す。
    public string SigningCertificatePassword { get; set; } = "";
    // 暗号化アサーションの復号用の秘密鍵（PFX。#463）。指定したときだけ暗号化アサーションを受け付ける。既定は空（受け付けない）。
    // 世代交代の間は複数並べる（どれかで復号できればよく、SP のメタデータには全部を載せる）。
    public List<string> DecryptionCertificatePaths { get; set; } = [];
    public string DecryptionCertificatePassword { get; set; } = "";

    // IdP 起点の SLO（シングルログアウト。#464）を受けるか。既定は受けない。受けると、署名した LogoutRequest の利用者の
    // トークンと認可をすべて失効させる。応答の署名に SigningCertificatePath が要り、NameID で対応付けるため MatchAttribute は使えない。
    public bool SingleLogout { get; set; }
    // IdP の SLO の URL（HTTP-Redirect。応答の送り先）。IdpMetadataUrl を使わないときに指定する（使うときはメタデータから取る）。
    public string SingleLogoutUrl { get; set; } = "";

    internal bool UsesMetadata => IdpMetadataUrl.Length > 0;

    // 旧来の単一の Saml セクションが使われているか（IdentityProviders と併用するとき、空のままなら使わない）。
    internal bool IsConfigured => IdpEntityId.Length > 0 || EntityId.Length > 0 || SingleSignOnUrl.Length > 0 || IdpMetadataUrl.Length > 0 || SigningCertificatePaths.Count > 0;

    [GeneratedRegex(@"^[A-Za-z0-9_.:/#-]{1,256}$", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();

    // SP の EntityID（設定が空のとき既定）。
    public static string DefaultEntityId(BridgeOptions options) => new Uri(new Uri(options.Issuer), MetadataPath.TrimStart('/')).AbsoluteUri;
    public string EffectiveEntityId(BridgeOptions options) => EntityId.Length > 0 ? EntityId : DefaultEntityId(options);
    // IdP に登録する ACS の URL（サブパスでも PathBase を含む）。
    public static string AcsUrl(BridgeOptions options) => new Uri(new Uri(options.Issuer), AcsPath.TrimStart('/')).AbsoluteUri;

    internal void Validate(bool allowHttp)
    {
        if (IdpEntityId.Length is < 1 or > 1024 || IdpEntityId.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            throw new InvalidOperationException("Saml:IdpEntityId を 1～1024 文字（空白・制御文字なし）で指定してください。IdP のメタデータの entityID と完全一致させます。");
        }

        if (EntityId.Length > 1024 || EntityId.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            throw new InvalidOperationException("Saml:EntityId は 1024 文字以内で、空白・制御文字を含めないでください。");
        }

        if (UsesMetadata)
        {
            if (SingleSignOnUrl.Length > 0 || SigningCertificatePaths.Count > 0)
            {
                throw new InvalidOperationException("Saml:IdpMetadataUrl と、SingleSignOnUrl・SigningCertificatePaths は同時に指定できません（どちらか一方で IdP の情報を与えてください）。");
            }

            RequireHttpUrl(IdpMetadataUrl, allowHttp, "Saml:IdpMetadataUrl");
        }
        else
        {
            if (SingleSignOnUrl.Length == 0 || SigningCertificatePaths.Count == 0)
            {
                throw new InvalidOperationException("Saml には、IdpMetadataUrl か、SingleSignOnUrl と SigningCertificatePaths（IdP の署名用の公開証明書）の両方が必要です。");
            }

            RequireHttpUrl(SingleSignOnUrl, allowHttp, "Saml:SingleSignOnUrl");
            if (SigningCertificatePaths.Any(p => string.IsNullOrWhiteSpace(p) || !File.Exists(p)))
            {
                throw new InvalidOperationException("Saml:SigningCertificatePaths のファイルが見つかりません。");
            }
        }

        if (MatchAttribute.Length > 0 && !AttributeName().IsMatch(MatchAttribute))
        {
            throw new InvalidOperationException("Saml:MatchAttribute に属性名（英数字と . _ : / # -）を指定してください。");
        }

        if (DisplayName.Length > 64 || DisplayName.Any(char.IsControl))
        {
            throw new InvalidOperationException("Saml:DisplayName は 64 文字以内で、制御文字を含めないでください。");
        }

        if (ClockSkewSeconds is < 0 or > 300 || TimeoutSeconds is < 1 or > 60 || AutomaticRefreshMinutes is < 5 or > 10080 || MinimumRefreshMinutes is < 1 or > 60)
        {
            throw new InvalidOperationException("Saml の ClockSkewSeconds（0～300）・TimeoutSeconds（1～60）・AutomaticRefreshMinutes（5～10080）・MinimumRefreshMinutes（1～60）が範囲外です。");
        }

        if (CaCertificatePath.Length > 0 && !File.Exists(CaCertificatePath))
        {
            throw new InvalidOperationException("Saml の CaCertificatePath のファイルが見つかりません。");
        }

        if (RequireRecentAuthentication && !ForceReauthentication)
        {
            throw new InvalidOperationException("Saml:RequireRecentAuthentication を使うには Saml:ForceReauthentication を true にしてください（ForceAuthn を送らないと、IdP は正当に既存のセッションを再利用するため、常に拒否されます）。");
        }

        if (SignAuthnRequest && SigningCertificatePath.Length == 0)
        {
            throw new InvalidOperationException("Saml:SignAuthnRequest を使うには Saml:SigningCertificatePath（秘密鍵付きの PFX）が必要です。");
        }

        if (!SignAuthnRequest && !SingleLogout && SigningCertificatePath.Length > 0)
        {
            throw new InvalidOperationException("Saml:SigningCertificatePath は Saml:SignAuthnRequest または Saml:SingleLogout が true のときだけ指定してください。");
        }

        if (SingleLogout && SigningCertificatePath.Length == 0)
        {
            throw new InvalidOperationException("Saml:SingleLogout を使うには、応答の署名用の Saml:SigningCertificatePath が必要です。");
        }

        if (SingleLogout && MatchAttribute.Length > 0)
        {
            throw new InvalidOperationException("Saml:SingleLogout は Saml:MatchAttribute と併用できません（LogoutRequest は NameID だけを持つため）。");
        }

        if (!SingleLogout && SingleLogoutUrl.Length > 0)
        {
            throw new InvalidOperationException("Saml:SingleLogoutUrl は Saml:SingleLogout が true のときだけ指定してください。");
        }

        if (SingleLogout && UsesMetadata == (SingleLogoutUrl.Length > 0))
        {
            throw new InvalidOperationException("Saml:SingleLogout の応答の送り先は、IdpMetadataUrl を使うときはメタデータから取り（SingleLogoutUrl は指定しない）、使わないときは SingleLogoutUrl で指定してください。");
        }

        if (SingleLogoutUrl.Length > 0)
        {
            RequireHttpUrl(SingleLogoutUrl, allowHttp, "Saml:SingleLogoutUrl");
        }

        if (SigningCertificatePath.Length > 0 && !File.Exists(SigningCertificatePath))
        {
            throw new InvalidOperationException("Saml:SigningCertificatePath のファイルが見つかりません。");
        }

        if (DecryptionCertificatePaths.Count > 5 || DecryptionCertificatePaths.Any(path => string.IsNullOrWhiteSpace(path) || !File.Exists(path)))
        {
            throw new InvalidOperationException("Saml:DecryptionCertificatePaths には、存在する PFX のファイルを 5 個まで指定してください。");
        }

        Match.Validate("Saml:Match");
        IdpMatchOptions.ValidateMappings("Saml", UserMappings, Match);
        AttributeAccess.Validate("Saml:AttributeAccess", AttributeName(), null);
    }

    private static void RequireHttpUrl(string value, bool allowHttp, string name)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment)
            || (uri.Scheme != "https" && !(allowHttp && uri.Scheme == "http" && uri.IsLoopback)))
        {
            throw new InvalidOperationException($"{name} は HTTPS の URL（ユーザー情報・フラグメントなし）を指定してください。HTTP はローカル開発専用です。");
        }
    }
}
