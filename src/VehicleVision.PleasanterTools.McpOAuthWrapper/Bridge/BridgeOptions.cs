using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public sealed class BridgeOptions
{
    public bool Enabled { get; set; }
    public string Issuer { get; set; } = "https://localhost:7042/";
    public string PleasanterUrl { get; set; } = "https://localhost/";
    public int TenantId { get; set; } = 1;
    public string DatabaseTimeZoneId { get; set; } = "UTC";
    [System.Text.Json.Serialization.JsonIgnore]
    public DateTime DatabaseNow => TimeZoneInfo.ConvertTimeFromUtc(DateTime.UtcNow, TimeZoneInfo.FindSystemTimeZoneById(DatabaseTimeZoneId));
    public string StateStore { get; set; } = "Sqlite";
    public string KvsConnectionString { get; set; } = "";
    public string KvsKeyPrefix { get; set; } = "pleasanter-mcp-oauth";
    public string StateDirectory { get; set; } = "App_Data/Wrapper";
    public string SigningCertificatePath { get; set; } = "";
    public string EncryptionCertificatePath { get; set; } = "";
    public string SigningCertificateBase64 { get; set; } = "";
    public string EncryptionCertificateBase64 { get; set; } = "";
    public string SigningCertificateThumbprint { get; set; } = "";
    public string EncryptionCertificateThumbprint { get; set; } = "";
    public string CertificateStoreName { get; set; } = "My";
    public string CertificateStoreLocation { get; set; } = "CurrentUser";
    public CloudCertificateOptions SigningCertificateCloud { get; set; } = new();
    public CloudCertificateOptions EncryptionCertificateCloud { get; set; } = new();
    // ローテーション用の旧世代。検証・復号だけに使い、新しい署名・暗号化には使わない。未指定なら何も追加しない。
    // 旧世代の入力方式も Path／Base64／Thumbprint／Cloud のいずれか一つ。ストアの名前と場所、パスワードは現行と共通。
    public string PreviousSigningCertificatePath { get; set; } = "";
    public string PreviousEncryptionCertificatePath { get; set; } = "";
    public string PreviousSigningCertificateBase64 { get; set; } = "";
    public string PreviousEncryptionCertificateBase64 { get; set; } = "";
    public string PreviousSigningCertificateThumbprint { get; set; } = "";
    public string PreviousEncryptionCertificateThumbprint { get; set; } = "";
    public CloudCertificateOptions PreviousSigningCertificateCloud { get; set; } = new();
    public CloudCertificateOptions PreviousEncryptionCertificateCloud { get; set; } = new();
    public string CertificatePassword { get; set; } = "";
    public bool AllowDevelopmentHttp { get; set; }
    // MCP のパスで HTTPS を必須にする（#432。McpServer の Auth.RequireTls と同じ意味）。既定 true。
    // false にしても、認可・トークンなど MCP 以外のパスは HTTPS のまま。
    public bool RequireTls { get; set; } = true;
    public List<string> TrustedProxyAddresses { get; set; } = [];
    // 信頼するプロキシを CIDR（IPv4・IPv6）で指定する。TrustedProxyAddresses と併用でき、どちらかに一致すれば信頼する。
    public List<string> TrustedProxyNetworks { get; set; } = [];
    // 転送ヘッダーを右（直近のプロキシ）から辿る最大の段数。既定の 1 は従来と同じ。信頼外のアドレスに当たった時点で止まる。
    public int ForwardLimit { get; set; } = 1;
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesTrustedProxy => TrustedProxyAddresses.Count > 0 || TrustedProxyNetworks.Count > 0;
    public List<string> AllowedOrigins { get; set; } = [];
    // ブラウザ上の MCP クライアント向けに CORS の応答ヘッダーとプリフライトへの応答を返す（#392）。許可する Origin は AllowedOrigins。
    public bool EnableCors { get; set; }
    public List<OAuthClient> Clients { get; set; } = [];
    public List<string> AllowedRedirectUris { get; set; } = [];
    public bool AllowDynamicClientRegistration { get; set; }
    // 動的登録で作るクライアントの上限。同じ名前と redirect URI は同じクライアントを返す。
    public int MaxDynamicClients { get; set; } = 100;
    // アクセストークンの有効分数（1～1440）。失効・無効化は有効期間によらず次の MCP リクエストで効く。
    public int AccessTokenMinutes { get; set; } = 15;
    // リフレッシュトークンの有効日数（1～90）。
    public int RefreshTokenDays { get; set; } = 1;
    // 発行するアクセストークンの形式（#429）。Reference（既定。参照型の不透明トークン）か Jwt（署名付き JWT）。
    // 検証はどちらの形式も受けるので、切り替える前に発行したアクセストークンも期限まで使える。
    public string AccessTokenFormat { get; set; } = ReferenceTokenFormat;
    public const string ReferenceTokenFormat = "Reference";
    public const string JwtTokenFormat = "Jwt";
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesJwtAccessTokens => string.Equals(AccessTokenFormat, JwtTokenFormat, StringComparison.OrdinalIgnoreCase);
    // OAuth を使わない API キーでの直接接続（#428）。既定は無効。
    public DirectApiKeyOptions DirectApiKey { get; set; } = new();

    // 有効にするログインモード（ApiKey／PleasanterSession）。未指定は ApiKey だけ。
    // 設定の結合は既定値へ追記されるため、既定を持たせず、読み取り側で補う。
    public List<string> LoginModes { get; set; } = [];
    public PleasanterSessionOptions PleasanterSession { get; set; } = new();
    // ID／パスワードモード（規約 7 の特例 1）の設定。LoginModes に Password を含めたときだけ使う。
    public PasswordLoginOptions PasswordLogin { get; set; } = new();
    // 許可・拒否リスト（#213）。テナント・組織・グループ・利用者の ID で、ラッパーへ入れる人を許可または拒否する。
    // 許可が未設定なら全員を許可し、拒否が許可に勝つ。全ログインモード共通。
    public BridgeAccessRulesOptions ConnectionAccess { get; set; } = new();
    // IdP 連携モード（OIDC。#214）の設定。LoginModes に Oidc を含めたときだけ使う。
    public OidcLoginOptions Oidc { get; set; } = new();
    // パスキーログインモード（#421）の設定。LoginModes に Passkey を含めたときだけ使う（既定は無効）。
    public PasskeyLoginOptions PasskeyLogin { get; set; } = new();
    // Windows ログインモード（統合 Windows 認証。#314）の設定。LoginModes に Windows を含めたときだけ使う。
    public WindowsLoginOptions Windows { get; set; } = new();
    // API キーモードの 2 段階目（Pleasanter 登録済みの TOTP。#298）。既定は無効。
    public TotpOptions Totp { get; set; } = new();
    // SAML 連携ログインモード（#255）の設定。LoginModes に Saml を含めたときだけ使う。
    public SamlLoginOptions Saml { get; set; } = new();
    // 追加の IdP の一覧（#297）。IdP 連携（Oidc・Saml）を複数登録するときに使う。単一の Oidc・Saml は、そのまま読める（URL も変わらない）。
    // LoginModes に、使う Protocol（Oidc または Saml）を含めたときだけ有効。
    public List<IdentityProviderOptions> IdentityProviders { get; set; } = [];
    // MCP 通信の流量制限（#250）。既定は無効。
    public McpRateLimitOptions McpRateLimit { get; set; } = new();
    public BridgeAdminOptions Admin { get; set; } = new();
    // ログイン中の API キーの自動発行（規約 7 の特例 2(c)、#388）。既定は無効。
    public AutoIssueApiKeyOptions AutoIssueApiKey { get; set; } = new();
    public List<McpToolSetOptions> ToolSets { get; set; } = [];
    // 外部の IdP のアクセストークンを /mcp で直接受ける（#431）。既定は無効。有効にすると組み込みの OAuth は使えない。
    public BearerTokenOptions BearerToken { get; set; } = new();

    public const string ApiKeyMode = "ApiKey";
    public const string PleasanterSessionMode = "PleasanterSession";
    // 名前に Password を含めない（CodeQL が、ログインモードの名前を機密情報と誤検知するため。#328）。設定に書く値は "Password" のまま。
    public const string IdPassMode = "Password";
    public const string OidcMode = "Oidc";
    public const string WindowsMode = "Windows";
    public const string PasskeyMode = "Passkey";
    public const string SamlMode = "Saml";

    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesApiKeyLogin => !BearerToken.Enabled && (LoginModes.Count == 0 || LoginModes.Contains(ApiKeyMode, StringComparer.OrdinalIgnoreCase));
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesPleasanterSessionLogin => LoginModes.Contains(PleasanterSessionMode, StringComparer.OrdinalIgnoreCase);
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesPasswordLogin => LoginModes.Contains(IdPassMode, StringComparer.OrdinalIgnoreCase);
    // ID／パスワードモードの 2 段階目（#239）が有効か。Password を LoginModes に含めたときだけ意味を持つ。
    [System.Text.Json.Serialization.JsonIgnore]
    public bool PasswordTotpEnabled => UsesPasswordLogin && PasswordLogin.Totp.Enabled;
    // Windows ログインモードの 2 段階目が有効か。
    [System.Text.Json.Serialization.JsonIgnore]
    public bool WindowsTotpEnabled => UsesWindowsLogin && Windows.Totp.Enabled;
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesOidcLogin => LoginModes.Contains(OidcMode, StringComparer.OrdinalIgnoreCase);
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesWindowsLogin => LoginModes.Contains(WindowsMode, StringComparer.OrdinalIgnoreCase);
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesPasskeyLogin => LoginModes.Contains(PasskeyMode, StringComparer.OrdinalIgnoreCase);
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesSamlLogin => LoginModes.Contains(SamlMode, StringComparer.OrdinalIgnoreCase);

    // 有効な IdP（OIDC・SAML）を、画面に並べる順（旧来の Oidc、旧来の Saml、IdentityProviders の順）で返す。
    // 旧来の Oidc・Saml は、IdentityProviders に同じプロトコルがあり、かつ旧来の設定が空のときだけ使わない
    // （併用しないなら従来どおり必ず使い、設定漏れは起動時に拒否する）。
    public IReadOnlyList<IdpProvider> IdpProviders()
    {
        var providers = new List<IdpProvider>();
        if (UsesOidcLogin && (Oidc.IsConfigured || !IdentityProviders.Any(p => p.Protocol == OidcMode)))
        {
            providers.Add(new IdpProvider(IdpProvider.LegacyOidcId, OidcMode, Oidc.DisplayName, true, Oidc, null));
        }

        if (UsesSamlLogin && (Saml.IsConfigured || !IdentityProviders.Any(p => p.Protocol == SamlMode)))
        {
            providers.Add(new IdpProvider(IdpProvider.LegacySamlId, SamlMode, Saml.DisplayName, true, null, Saml));
        }

        foreach (var entry in IdentityProviders)
        {
            if (entry.Protocol == OidcMode && UsesOidcLogin && entry.Oidc is { } oidc)
            {
                oidc.DisplayName = entry.DisplayName;
                providers.Add(new IdpProvider(entry.Id, OidcMode, entry.DisplayName, false, oidc, null));
            }
            else if (entry.Protocol == SamlMode && UsesSamlLogin && entry.Saml is { } saml)
            {
                saml.DisplayName = entry.DisplayName;
                providers.Add(new IdpProvider(entry.Id, SamlMode, entry.DisplayName, false, null, saml));
            }
        }

        return providers;
    }
    // 利用者へ見せるリンクと表示用の接続先。内部の経路を PleasanterUrl に指定した構成では PublicUrl を使う。
    [System.Text.Json.Serialization.JsonIgnore]
    public string PleasanterDisplayUrl => string.IsNullOrWhiteSpace(PleasanterSession.PublicUrl) ? PleasanterUrl : PleasanterSession.PublicUrl;

    // Issuer のパス（例 https://example.com/wrapper/）を許可する。IIS のサブアプリ・App Service の仮想アプリケーション・
    // プロキシのサブパス振り分けで使う。既定は false（Issuer は専用ホストのルート URL）。
    public bool AllowIssuerSubPath { get; set; }

    // Issuer のパス部分（末尾の / なし。ルートなら空）。起動時の検証後に使う。
    [System.Text.Json.Serialization.JsonIgnore]
    public string PathBase => new Uri(Issuer).AbsolutePath.TrimEnd('/');

    // ラッパーの公開 MCP エンドポイントのパス（Issuer のサブパスからの相対）。既定は /mcp。
    // Pleasanter 標準の /mcp と同じホストで重ならないよう、別のパスにできる（例 /wrapper/mcp）。
    // 上流の Pleasanter へは、この設定に関係なく常に /mcp で中継する。
    public string McpPath { get; set; } = "/mcp";

    public bool EnableSse { get; set; } = true;

    // true のとき、MCP の中継で利用者の接続元 IP を X-Forwarded-For として Pleasanter へ渡す（API キーの IP 制限の評価に使われる。#424）。
    // 既定は false（ラッパーの IP を許可している環境が、急に拒否されないようにするため）。
    public bool ForwardClientIpToMcp { get; set; }

    // テナントの許可 IP アドレスを確かめない利用者（#450）。本体の Security.json の IpRestrictionExcludeMembers と同じ書き方。
    public List<string> IpRestrictionExcludeMembers { get; set; } = [];

    // 成功した MCP のツール呼び出しを監査ログに残す（#438）。既定は無効。
    public bool AuditToolCalls { get; set; }

    [System.Text.Json.Serialization.JsonIgnore]
    public string Resource => new Uri(new Uri(Issuer), McpPath.TrimStart('/')).AbsoluteUri;
}

// OAuth を使わない API キーでの直接接続の設定（#428）。
public sealed class DirectApiKeyOptions
{
    public const int MaxLimit = 1000;

    public bool Enabled { get; set; }
    // 接続元ごとの、15 分あたりの失敗の上限。認証中の要求も一時的に 1 回分を使う。
    public int MaxFailedAttemptsPerIp { get; set; } = 20;
}

public sealed class BridgeAdminOptions
{
    public bool Enabled { get; set; }
    public List<int> AllowedUserIds { get; set; } = [];
    public bool IncludeTenantManagers { get; set; }
    public bool ExcludeTenantManagers { get; set; }
    public bool EnableConnectorExport { get; set; }
    public AccessRulesOptions AccessRules { get; set; } = new();
}

public sealed class McpToolSetOptions
{
    public List<string> Tools { get; set; } = [];
    public AccessRulesOptions AccessRules { get; set; } = new();
}

// 許可・拒否リストの設定。評価の部品（AccessRules）の設定に、ラッパー固有の項目を足す。
public sealed class BridgeAccessRulesOptions : AccessRulesOptions
{
    public const int MaxCacheSeconds = 300;

    // グループの所属情報（秘密ではない。API キーは含まない）を保持する秒数。0（既定）は保持せず、MCP 通信のたびに DB から読む。
    // 0 より大きくすると DB の負荷は下がるが、グループの変更が反映されるまで最大でこの秒数かかる。
    // 利用者の状態（無効・ロックアウト・組織・API キー）は、この設定に関係なく毎回 DB から読む。
    public int CacheSeconds { get; set; }

    public new IReadOnlyList<string> Validate()
    {
        var problems = new List<string>(base.Validate());
        if (CacheSeconds is < 0 or > MaxCacheSeconds)
        {
            problems.Add($"CacheSeconds must be from 0 to {MaxCacheSeconds}.");
        }

        return problems;
    }
}

// Pleasanter ログイン再利用モード（同一ドメイン構成）の設定。LoginModes に PleasanterSession を含めたときだけ使う。
public sealed class PleasanterSessionOptions
{
    // 本人確認のために Pleasanter へ渡す Cookie の名前（分割された名前 + C1, C2... も含める）。ほかの Cookie は渡さない。
    public string CookieName { get; set; } = ".AspNetCore.Cookies";
    // 未ログインのときに転送する Pleasanter のログインのパス（同一ホスト）。戻り先はラッパーのパスだけを付ける。
    public string LoginPath { get; set; } = "/users/login";
    // 利用者に見せる Pleasanter の公開 URL。空なら PleasanterUrl。Cookie が届く条件（同じホスト名）の確認にも使う。
    public string PublicUrl { get; set; } = "";
    // PleasanterUrl にコンテナ間の HTTP（内部ホストのみ）を許可する。既定は拒否。
    public bool AllowInternalHttp { get; set; }
    // 本人確認の API 呼び出しのタイムアウト（秒）。
    public int TimeoutSeconds { get; set; } = 10;
    // 規約 7 の特例 2(b)（#221）。API キーが未発行の利用者が、確認画面で明示して実行したときだけ、本体の createapikey を
    // 利用者の Cookie で呼ぶ。既定は無効。既存のキーがある利用者には呼ばない。
    public bool AllowCreateApiKey { get; set; }
    public LoginPolicyRules? LoginPolicy { get; set; }
    public bool RequireTenantManager { get; set; }
    public bool TenantManagerOrLoginPolicy { get; set; }
    public int PrivilegedTenantId { get; set; }
    public List<string> PrivilegedUsers { get; set; } = [];
}

public sealed class CloudCertificateOptions
{
    public string Provider { get; set; } = "";
    public string SecretId { get; set; } = "";
    public string Version { get; set; } = "";
    public string Region { get; set; } = "";
    public string OciAuthentication { get; set; } = "InstancePrincipal";
    public string OciConfigProfile { get; set; } = "DEFAULT";
}

public sealed class OAuthClient
{
    public string ClientId { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public List<string> RedirectUris { get; set; } = [];

    // public（既定。PKCE だけ）か confidential（PKCE に加えてクライアントシークレットで認証する）。大文字小文字は区別しない。
    public string ClientType { get; set; } = PublicType;

    // confidential のシークレット。General.json に書かず、環境変数 MCP_GENERAL_Clients__{番号}__ClientSecret だけで渡す（書くと起動しない）。
    [System.Text.Json.Serialization.JsonIgnore]
    public string ClientSecret { get; set; } = "";

    public const string PublicType = "public";
    public const string ConfidentialType = "confidential";

    internal bool IsConfidential => (ClientType ?? "").Trim().Equals(ConfidentialType, StringComparison.OrdinalIgnoreCase);
}

// App_Data/Parameters/Rds.json は本体と同じフラットなレイアウト。
public sealed class RdsOptions
{
    public string Dbms { get; set; } = "PostgreSQL";
    public string Provider { get; set; } = "Local";
    public string UserConnectionString { get; set; } = "";
    // 任意。ID／パスワードモードが Users の Password などを読むための、別の読み取り専用の接続文字列。
    // 未設定なら UserConnectionString を使う。設定すると、ほかのモードの接続（UserConnectionString）に Password 列の権限を与えずに済む。
    public string PasswordConnectionString { get; set; } = "";
    // 任意。TOTP の 2 段階目が Users の SecretKey などを読むための、別の読み取り専用の接続文字列。未設定なら UserConnectionString を使う。
    public string TotpConnectionString { get; set; } = "";
    // パスキーログイン（#421）が Passkeys を読む接続。未設定なら UserConnectionString。
    public string PasskeyConnectionString { get; set; } = "";
    public int SqlCommandTimeOut { get; set; } = 30;
}
