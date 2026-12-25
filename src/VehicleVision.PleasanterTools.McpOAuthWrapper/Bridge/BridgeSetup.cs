using StackExchange.Redis;
using VehicleVision.PleasanterTools.Core.Ldap;
using VehicleVision.PleasanterTools.Core.Passkey;
using VehicleVision.PleasanterTools.Core.Security;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge.Kvs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using VehicleVision.PleasanterTools.SessionLink;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public static class BridgeSetup
{
    internal static void ValidateTokenLifetimes(BridgeOptions options)
    {
        if (options.AccessTokenMinutes is < 1 or > 1440)
        {
            throw new InvalidOperationException("AccessTokenMinutes は 1～1440 で設定してください。");
        }

        if (options.RefreshTokenDays is < 1 or > 90)
        {
            throw new InvalidOperationException("RefreshTokenDays は 1～90 で設定してください。");
        }
    }

    internal static void ValidateAccessTokenFormat(BridgeOptions options)
    {
        if (!options.UsesJwtAccessTokens
            && !string.Equals(options.AccessTokenFormat, BridgeOptions.ReferenceTokenFormat, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("AccessTokenFormat は Reference か Jwt を指定してください。");
        }
    }

    // 直接接続は API キーのログインと同じ強さの入口なので、API キーでの接続を認めていない構成や、2 段階目を迂回する構成では拒否する。
    internal static void ValidateDirectApiKey(BridgeOptions options)
    {
        if (!options.DirectApiKey.Enabled)
        {
            return;
        }

        if (options.DirectApiKey.MaxFailedAttemptsPerIp is < 1 or > DirectApiKeyOptions.MaxLimit)
        {
            throw new InvalidOperationException($"DirectApiKey:MaxFailedAttemptsPerIp は 1～{DirectApiKeyOptions.MaxLimit} で設定してください。");
        }

        if (!options.UsesApiKeyLogin)
        {
            throw new InvalidOperationException("DirectApiKey:Enabled は、LoginModes に ApiKey を含めたときだけ指定できます（IdP などのログインを迂回させないため）。");
        }

        if (options.Totp.Enabled)
        {
            throw new InvalidOperationException("DirectApiKey:Enabled は Totp:Enabled と併用できません（2 段階認証を通らずに接続できるため）。");
        }
    }

    public static void AddBridge(this WebApplicationBuilder builder, BridgeOptions options)
    {
        var root = builder.Environment.ContentRootPath;
        var rdsConfig = new ConfigurationBuilder().SetBasePath(root)
            .AddJsonFile("App_Data/Parameters/Rds.json", optional: false)
            .AddEnvironmentVariables("MCP_RDS_").Build();
        var rds = rdsConfig.Get<RdsOptions>() ?? throw new InvalidOperationException("Rds.json が必要です。");
        if (rds.Provider != "Local" || string.IsNullOrWhiteSpace(rds.UserConnectionString)
            || rds.UserConnectionString.Contains('#') || rds.PasswordConnectionString.Contains('#') || rds.TotpConnectionString.Contains('#')
            || rds.PasskeyConnectionString.Contains('#') || rds.SqlCommandTimeOut is < 1 or > 120)
        {
            throw new InvalidOperationException("Rds.json に読み取り専用 UserConnectionString と 1～120 秒のタイムアウトを設定してください。");
        }

        if (rds.Dbms.ToLowerInvariant() is not ("postgresql" or "sqlserver" or "mysql"))
        {
            throw new InvalidOperationException("Dbms は PostgreSQL、SQLServer、MySQL のいずれかです。");
        }

        if (options.TenantId <= 0)
        {
            throw new InvalidOperationException("TenantId を確認してください。");
        }

        if (options.MaxDynamicClients is < 1 or > 10000)
        {
            throw new InvalidOperationException("MaxDynamicClients は 1～10000 で設定してください。");
        }

        ValidateTokenLifetimes(options);
        var bearer = options.BearerToken.Enabled;
        if (bearer)
        {
            BearerTokenOptions.ValidateExclusive(options);
        }

        ValidateAccessTokenFormat(options);
        ValidateDirectApiKey(options);
        if (options.IpRestrictionExcludeMembers.Any(member => !PasskeyLoginOptions.IsExcludeMember(member)))
        {
            throw new InvalidOperationException("IpRestrictionExcludeMembers は User{ID}・Dept{ID}・Group{ID}（ID は 1 以上）で指定してください。");
        }

        ValidateLoginModes(options);
        ValidateTotp(options);
        ValidateAccessRules(options);
        ValidateMcpRateLimit(options);
        TrustedProxySettings.Validate(options);
        ValidateMcpPath(options);
        AutoIssueApiKeySetup.Validate(options, rds);
        if (options.AutoIssueApiKey.Enabled)
        {
            // 証左のファイルは ContentRoot からの相対で解決し、置き場を起動時に作る（作れなければ起動しない）。
            options.AutoIssueApiKey.EvidenceLogPath = Path.GetFullPath(options.AutoIssueApiKey.EvidenceLogPath, root);
            Directory.CreateDirectory(Path.GetDirectoryName(options.AutoIssueApiKey.EvidenceLogPath)!);
        }
        _ = TimeZoneInfo.FindSystemTimeZoneById(options.DatabaseTimeZoneId);
        var allowHttp = options.AllowDevelopmentHttp && builder.Environment.IsDevelopment();
        if (options.AllowDevelopmentHttp && !builder.Environment.IsDevelopment())
        {
            throw new InvalidOperationException("HTTP の許可は Development 環境専用です。");
        }

        if (options.UsesOidcLogin || options.UsesSamlLogin || options.IdentityProviders.Count > 0)
        {
            IdpProviderRules.Validate(options, allowHttp);
        }

        if (options.UsesWindowsLogin)
        {
            options.Windows.Validate();
        }

        if (bearer)
        {
            options.BearerToken.Validate(allowHttp);
        }

        options.Issuer = ValidateUrl(options.Issuer, allowHttp);
        var issuerPath = new Uri(options.Issuer).AbsolutePath;
        if (issuerPath != "/" && !options.AllowIssuerSubPath)
        {
            throw new InvalidOperationException("Issuer は専用ホストのルート URL を指定してください（サブパスで公開する場合は AllowIssuerSubPath を true にします）。");
        }

        // サブパスは 1 つ以上のセグメントで、予約文字や . / .. を含めない。
        if (issuerPath != "/" && !System.Text.RegularExpressions.Regex.IsMatch(issuerPath, "^(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+/$"))
        {
            throw new InvalidOperationException("Issuer のサブパスは、英数字と . _ ~ - だけのセグメントを / で区切って指定してください（例 https://example.com/wrapper/）。");
        }

        options.PleasanterUrl = ValidateUrl(options.PleasanterUrl, allowHttp, options.PleasanterSession.AllowInternalHttp);
        if (!string.IsNullOrWhiteSpace(options.PleasanterSession.PublicUrl))
        {
            options.PleasanterSession.PublicUrl = ValidateUrl(options.PleasanterSession.PublicUrl, allowHttp);
        }
        var adminRules = options.Admin.AccessRules;
        adminRules.Allow.UserIds = [.. adminRules.Allow.UserIds, .. options.Admin.AllowedUserIds];
        adminRules.Allow.TenantManagers |= options.Admin.IncludeTenantManagers;
        adminRules.Deny.TenantManagers |= options.Admin.ExcludeTenantManagers;
        var adminProblems = adminRules.Validate();
        if (adminProblems.Count > 0)
        {
            throw new InvalidOperationException("Admin.AccessRules の設定が不正です。 " + string.Join(" ", adminProblems));
        }
        if (options.Admin.Enabled && (!options.UsesPleasanterSessionLogin
            || adminRules.Allow.IsEmpty
            || !string.Equals(new Uri(options.Issuer).Authority, new Uri(options.PleasanterDisplayUrl).Authority, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("Admin.Enabled には同一ホストの PleasanterSession と、管理画面の許可条件が必要です。");
        }
        McpToolPolicy.Validate(options);
        foreach (var uri in options.AllowedRedirectUris.Concat(options.Clients.SelectMany(c => c.RedirectUris)))
        {
            ValidateRedirect(uri, allowHttp);
        }

        ValidateClients(options);

        foreach (var origin in options.AllowedOrigins)
        {
            ValidateUrl(origin.TrimEnd('/') + "/", allowHttp);
        }
        // IIS 統合が設定する既定の転送元を、空の信頼一覧で消さない。
        if (options.UsesTrustedProxy)
        {
            var issuerHost = new Uri(options.Issuer).Host;
            builder.Services.Configure<ForwardedHeadersOptions>(forwarded => TrustedProxySettings.Apply(forwarded, options, issuerHost));
        }

        if (!bearer && !options.Clients.Any() && !options.AllowDynamicClientRegistration)
        {
            throw new InvalidOperationException("OAuth クライアントまたは許可済み redirect URI 付き動的登録を設定してください。");
        }

        if (options.AllowDynamicClientRegistration && options.AllowedRedirectUris.Count == 0)
        {
            throw new InvalidOperationException("動的登録には AllowedRedirectUris の明示的な許可一覧が必要です。");
        }

        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(rds);
        builder.Services.AddSingleton<IPleasanterConnectionFactory, PleasanterConnectionFactory>();
        // 利用者の Cookie を扱う専用の HTTP クライアント。中継用の共有クライアントとは分ける。
        // ログイン再利用モードの Cookie の選別と本人確認は SessionLink に任せる（#283）。
        builder.Services.AddSingleton(_ => new PleasanterSsoClient(SsoOptions(options)));
        builder.Services.AddSingleton<IPleasanterApiKeyCreator>(_ => new PleasanterApiKeyCreator(options));
        builder.Services.AddScoped<IPleasanterUserStore, PleasanterUserStore>();
        builder.Services.AddSingleton<IPleasanterGroupStore, PleasanterGroupStore>();
        builder.Services.AddSingleton<AccessGate>();
        builder.Services.AddSingleton<IAccessGate>(provider => provider.GetRequiredService<AccessGate>());
        builder.Services.AddSingleton<McpToolPolicy>();
        if (options.UsesPasswordLogin)
        {
            builder.Services.AddScoped<IPleasanterCredentialStore, PleasanterCredentialStore>();
            if (options.PasswordLogin.UsesLdap)
            {
                builder.Services.AddSingleton<ILdapAuthenticator>(provider =>
                {
                    var servers = options.PasswordLogin.LdapServers.Select(server => CreateLdapAuthenticator(provider, server)).ToList();
                    return servers.Count == 1 ? servers[0] : new ChainedLdapAuthenticator(servers);
                });
            }

            builder.Services.AddScoped<PasswordLoginService>(provider => new PasswordLoginService(options,
                provider.GetRequiredService<IPleasanterCredentialStore>(), provider.GetRequiredService<IPleasanterUserStore>(),
                provider.GetService<ILdapAuthenticator>(), provider.GetService<ILogger<PasswordLoginService>>()));
        }

        if (options.AutoIssueApiKey.Enabled)
        {
            // 書き込みは発行の中核（ApiKeyIssuance）の条件付き UPDATE だけ。読み取りの接続とは別の資格情報を使う。
            var auto = options.AutoIssueApiKey;
            ApiKeyIssuance.DbmsNames.TryParse(rds.Dbms, out var issueDbms);
            builder.Services.AddSingleton<ApiKeyIssuance.IApiKeyStore>(_ => new ApiKeyIssuance.AdoApiKeyStore(issueDbms,
                auto.ConnectionString, auto.CommandTimeoutSeconds, string.IsNullOrWhiteSpace(auto.SchemaName) ? null : auto.SchemaName));
            builder.Services.AddSingleton(provider =>
            {
                var secret = ApiKeyIssuance.KeyFingerprint.ParseSecret(auto.HmacSecretHex)!;
                var version = typeof(LoginApiKeyIssuer).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
                return new ApiKeyIssuance.ApiKeyIssueCore(provider.GetRequiredService<ApiKeyIssuance.IApiKeyStore>(),
                    new ApiKeyIssuance.EvidenceLog(auto.EvidenceLogPath, secret), secret,
                    ApiKeyIssuance.ConnectionFactory.Target(issueDbms, auto.ConnectionString), $"wrapper-login/{version}",
                    provider.GetService<TimeProvider>());
            });
            builder.Services.AddSingleton<IApiAccessStore, PleasanterApiAccessStore>();
            builder.Services.AddScoped<LoginApiKeyIssuer>();
        }

        var redis = options.StateStore.Equals("Redis", StringComparison.OrdinalIgnoreCase);
        if (!redis && !options.StateStore.Equals("Sqlite", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("StateStore は Sqlite または Redis を指定してください。");
        }

        Lazy<ConnectionMultiplexer>? connection = null;
        var protection = builder.Services.AddDataProtection().SetApplicationName("Pleasanter.McpOAuthWrapper");
        if (redis)
        {
            if (string.IsNullOrWhiteSpace(options.KvsConnectionString) || !System.Text.RegularExpressions.Regex.IsMatch(options.KvsKeyPrefix, "^[A-Za-z0-9:_-]{1,128}$"))
            {
                throw new InvalidOperationException("KvsConnectionString と専用の KvsKeyPrefix を指定してください。");
            }

            connection = new Lazy<ConnectionMultiplexer>(() =>
            {
                try
                {
                    var config = ConfigurationOptions.Parse(options.KvsConnectionString); config.AbortOnConnectFail = true;
                    return ConnectionMultiplexer.Connect(config);
                }
                catch (Exception ex) when (ex is RedisException or ArgumentException)
                { throw new InvalidOperationException("KVS に接続できません。接続先・認証・TLS の設定を確認してください。"); }
            });
            builder.Services.AddSingleton<IConnectionMultiplexer>(_ => connection.Value);
            builder.Services.AddSingleton<KvsBackend>();
            if (!bearer)
            {
                builder.Services.AddHostedService<KvsMaintenance>();
            }

            builder.Services.AddSingleton<IBridgeState, KvsBridgeState>();
            if (options.UsesPasskeyLogin)
            {
                builder.Services.AddSingleton<KvsPasskeyStore>();
                builder.Services.AddSingleton<IPleasanterPasskeyChallengeStore>(provider => provider.GetRequiredService<KvsPasskeyStore>());
                builder.Services.AddSingleton<IPleasanterPasskeyCounterStore>(provider => provider.GetRequiredService<KvsPasskeyStore>());
            }

            protection.PersistKeysToStackExchangeRedis(() => connection.Value.GetDatabase(), "{" + options.KvsKeyPrefix + "}:keys");
        }
        else
        {
            var directory = Path.GetFullPath(options.StateDirectory, root);
            Directory.CreateDirectory(directory);
            builder.Services.AddDbContextFactory<OAuthState>(db =>
            { db.UseSqlite($"Data Source={Path.Combine(directory, "oauth.db")}"); db.UseOpenIddict(); });
            builder.Services.AddSingleton<IBridgeState, SqliteBridgeState>();
            if (options.UsesPasskeyLogin)
            {
                builder.Services.AddDbContextFactory<PasskeyState>(db => db.UseSqlite($"Data Source={Path.Combine(directory, "passkey.db")}"));
                builder.Services.AddSingleton<SqlitePasskeyStore>();
                builder.Services.AddSingleton<IPleasanterPasskeyChallengeStore>(provider => provider.GetRequiredService<SqlitePasskeyStore>());
                builder.Services.AddSingleton<IPleasanterPasskeyCounterStore>(provider => provider.GetRequiredService<SqlitePasskeyStore>());
            }

            if (!bearer)
            {
                builder.Services.AddHostedService<SqliteMaintenance>();
            }

            protection.PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(directory, "keys")));
        }
        builder.Services.AddSingleton(provider => new AttemptGuard(provider.GetRequiredService<IBridgeState>(), LoginAttempts.Window));
        if (options.UsesPasskeyLogin)
        {
            builder.Services.AddSingleton<IPleasanterPasskeyStore, PleasanterPasskeyReader>();
            builder.Services.AddSingleton(provider => new PleasanterPasskeyVerifier(
                new PleasanterPasskeyOptions(options.PasskeyLogin.RpId, PasskeyLoginOptions.OriginOf(options.Issuer)),
                provider.GetRequiredService<IPleasanterPasskeyStore>(), provider.GetRequiredService<IPleasanterPasskeyChallengeStore>(),
                provider.GetRequiredService<IPleasanterPasskeyCounterStore>(), provider.GetService<TimeProvider>()));
        }

        if (options.Totp.Enabled || options.PasswordTotpEnabled || options.WindowsTotpEnabled)
        {
            builder.Services.AddSingleton<ITotpSecretStore, PleasanterTotpSecretStore>();
            builder.Services.AddSingleton(provider => new TotpVerifier(provider.GetRequiredService<ITotpSecretStore>(),
                provider.GetRequiredService<IBridgeState>(), provider.GetRequiredService<AttemptGuard>(), options.Totp,
                provider.GetRequiredService<ILogger<TotpVerifier>>(), provider.GetService<TimeProvider>()));
        }
        if (!bearer && (options.UsesOidcLogin || options.UsesWindowsLogin || options.UsesSamlLogin))
        {
            // IdP 連携（OIDC・SAML）と Windows ログインは、同じ対応付けの層（IdpUserResolver）で Users を 1 行に決める。
            builder.AddIdpUserResolution(options);
        }

        if (options.UsesOidcLogin)
        {
            builder.AddOidcLogin(options, allowHttp);
        }

        if (options.UsesWindowsLogin)
        {
            builder.AddWindowsLogin(options);
        }

        if (options.UsesSamlLogin)
        {
            builder.AddSamlLogin();
        }

        if (redis)
        {
            builder.Services.AddSingleton<IRateLimitStore, KvsRateLimitStore>();
        }
        else
        {
            builder.Services.AddSingleton<IRateLimitStore>(provider => new MemoryRateLimitStore(provider.GetService<TimeProvider>()));
        }

        builder.Services.AddSingleton(provider => new McpRateLimitSettings(options, Path.GetFullPath(options.StateDirectory, root),
            provider.GetService<KvsBackend>(), provider.GetRequiredService<ILogger<McpRateLimitSettings>>()));
        builder.Services.AddHostedService(provider => provider.GetRequiredService<McpRateLimitSettings>());
        builder.Services.AddSingleton(provider => new McpRateLimiter(options, provider.GetRequiredService<IRateLimitStore>(),
            provider.GetRequiredService<ILogger<McpRateLimiter>>(), provider.GetService<TimeProvider>(),
            provider.GetRequiredService<McpRateLimitSettings>(), provider.GetRequiredService<AccessGate>()));
        builder.Services.AddAntiforgery(anti =>
        {
            // __Host- の Cookie は Path=/ が必須。サブパスでは、サブパスに限定できる __Secure- を使う（Path は要求の PathBase）。
            anti.Cookie.Name = allowHttp ? "McpBridge.Antiforgery"
                : options.PathBase.Length > 0 ? "__Secure-McpBridge.Antiforgery" : "__Host-McpBridge.Antiforgery";
            anti.Cookie.SecurePolicy = allowHttp ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
            anti.Cookie.HttpOnly = true;
            anti.Cookie.SameSite = SameSiteMode.Strict;
        });

        // 配置方式に関係なく同じ永続証明書を使用する。
        // 外部の IdP のトークンを受ける構成（#431）は署名しないため、鍵の保護に使う暗号化用の証明書だけを読む。
        var signing = bearer ? null : CertificateLoader.Load(options, root, signing: true);
        var encryption = CertificateLoader.Load(options, root, signing: false);
        protection.ProtectKeysWithCertificate(encryption);
        // 旧世代は検証・復号だけに追加する。新しい署名・保護には現行の証明書だけを使う。
        var previousSigning = bearer ? null : CertificateLoader.LoadPrevious(options, root, signing: true);
        var previousEncryption = CertificateLoader.LoadPrevious(options, root, signing: false);
        if (signing is not null)
        {
            EnsureDistinct(signing, previousSigning, "署名用");
        }
        EnsureDistinct(encryption, previousEncryption, "暗号化用");
        if (previousEncryption is not null)
        {
            protection.UnprotectKeysWithAnyCertificate(previousEncryption);
        }
        if (bearer)
        {
            builder.AddExternalBearer(options, allowHttp);
        }
        else
        {
            builder.Services.AddOpenIddict()
                .AddCore(core =>
                {
                    if (!redis)
                    {
                        core.UseEntityFrameworkCore().UseDbContext<OAuthState>();
                    }
                    else
                    {
                        core.DisableEntityCaching();
                        core.SetDefaultApplicationEntity<KvsApplication>().SetDefaultAuthorizationEntity<KvsAuthorization>()
                            .SetDefaultScopeEntity<KvsScope>().SetDefaultTokenEntity<KvsToken>();
                        core.ReplaceApplicationStore<KvsApplication, KvsApplicationStore>().ReplaceAuthorizationStore<KvsAuthorization, KvsAuthorizationStore>()
                            .ReplaceScopeStore<KvsScope, KvsScopeStore>().ReplaceTokenStore<KvsToken, KvsTokenStore>();
                    }
                })
                .AddServer(server =>
                {
                    server.SetIssuer(new Uri(options.Issuer));
                    server.SetAuthorizationEndpointUris("connect/authorize");
                    server.SetTokenEndpointUris("connect/token");
                    server.SetRevocationEndpointUris("connect/revoke");
                    server.AllowAuthorizationCodeFlow().AllowRefreshTokenFlow();
                    server.RequireProofKeyForCodeExchange();
                    server.RegisterScopes("mcp");
                    server.RegisterResources(new Uri(options.Resource));
                    server.Configure(configuration => configuration.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain));
                    if (options.AllowDynamicClientRegistration)
                    {
                        server.AddEventHandler<OpenIddict.Server.OpenIddictServerEvents.HandleConfigurationRequestContext>(handler =>
                            handler.UseInlineHandler(context =>
                            {
                                context.Metadata["registration_endpoint"] = new Uri(new Uri(options.Issuer), "connect/register").AbsoluteUri;
                                return ValueTask.CompletedTask;
                            }));
                    }

                    server.SetAccessTokenLifetime(TimeSpan.FromMinutes(options.AccessTokenMinutes));
                    server.SetAuthorizationCodeLifetime(TimeSpan.FromMinutes(2));
                    server.SetRefreshTokenLifetime(TimeSpan.FromDays(options.RefreshTokenDays));
                    server.UseReferenceRefreshTokens();
                    if (options.UsesJwtAccessTokens)
                    {
                        // 暗号化せず署名だけの JWT にする。認可コードと更新トークンは従来どおり暗号化する。
                        server.DisableAccessTokenEncryption();
                        server.AddEventHandler(AccessTokenStamps.Handler.Descriptor);
                    }
                    else
                    {
                        server.UseReferenceAccessTokens();
                    }

                    server.AddSigningCertificate(signing!).AddEncryptionCertificate(encryption);
                    if (previousSigning is not null)
                    {
                        server.AddSigningKey(new X509SecurityKey(previousSigning));
                    }

                    if (previousEncryption is not null)
                    {
                        server.AddEncryptionKey(new X509SecurityKey(previousEncryption));
                    }

                    var asp = server.UseAspNetCore().EnableAuthorizationEndpointPassthrough().EnableTokenEndpointPassthrough();
                    if (allowHttp)
                    {
                        asp.DisableTransportSecurityRequirement();
                    }
                })
                .AddValidation(validation =>
                {
                    validation.UseLocalServer();
                    validation.AddAudiences(options.Resource);
                    validation.EnableTokenEntryValidation();
                    validation.UseAspNetCore();
                });
        }

        var authentication = builder.Services.AddAuthentication()
            .AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions, AdminAuthenticationHandler>(
                AdminAuthenticationHandler.SchemeName, _ => { });
        if (options.DirectApiKey.Enabled)
        {
            authentication.AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions, DirectApiKeyAuthenticationHandler>(
                DirectApiKeyAuthenticationHandler.SchemeName, _ => { });
        }

        // 形式を切り替えても発行済みの JWT を読めるように、読み取りは常に登録する。
        builder.Services.AddSingleton<AccessTokenStamps>();
        builder.Services.AddSingleton<AccessTokenStamps.Handler>();
        builder.Services.AddAuthorization();
        builder.Services.AddControllersWithViews(mvc => mvc.Filters.Add<AntiforgeryFailureFilter>());
        builder.Services.AddHttpForwarder();
        builder.Services.AddSingleton<SessionBinding>();
        builder.Services.AddSingleton(new HttpMessageInvoker(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = System.Net.DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(15)
        }));
        builder.Services.AddScoped<ContractIpRestriction>();
        builder.Services.AddScoped<McpProxy>();
        builder.Services.AddRateLimiter(limits =>
        {
            limits.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            limits.AddPolicy("oauth", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new FixedWindowRateLimiterOptions
                { PermitLimit = 30, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
        });
    }

    public static async Task InitializeBridgeAsync(this WebApplication app, BridgeOptions options)
    {
        await using var scope = app.Services.CreateAsyncScope();
        if (options.StateStore.Equals("Sqlite", StringComparison.OrdinalIgnoreCase))
        {
            await scope.ServiceProvider.GetRequiredService<OAuthState>().Database.EnsureCreatedAsync();
            if (options.UsesPasskeyLogin)
            {
                await using var passkeys = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<PasskeyState>>().CreateDbContextAsync();
                await passkeys.Database.EnsureCreatedAsync();
            }
        }

        WarnSessionConfiguration(app, options);
        WarnAccessRules(app, options);
        if (options.UsesPasskeyLogin && options.PasskeyLogin.NeedsRelatedOrigin(options.Issuer))
        {
            app.Logger.LogWarning("PasskeyLogin:RpId が Issuer のホストの親ドメインではありません。RP ID のホストの /.well-known/webauthn（Related Origin Requests）に Issuer のオリジンを載せていないと、ブラウザーがパスキーを使わせません。");
        }

        if (options.UsesPasswordLogin && options.PasswordLogin.UsesLdap)
        {
            foreach (var name in options.PasswordLogin.LdapServers.SelectMany(server => server.IgnoredSettings()).Distinct())
            {
                app.Logger.LogWarning("PasswordLogin:Ldap の {Name} は、選んでいる方式（DsProvider）では使いません。", name);
            }
        }

        if (options.BearerToken.Enabled)
        {
            return;
        }

        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        foreach (var client in options.Clients)
        {
            var descriptor = DescribeClient(client.ClientId, client.DisplayName, client.RedirectUris, options.Resource,
                client.IsConfidential ? client.ClientSecret : null);
            for (int retry = 0; retry < 3; retry++)
            {
                try
                {
                    var existing = await manager.FindByClientIdAsync(client.ClientId);
                    if (existing is null)
                    {
                        await manager.CreateAsync(descriptor);
                    }
                    else
                    {
                        await manager.UpdateAsync(existing, descriptor);
                    }

                    break;
                }
                catch (OpenIddictExceptions.ConcurrencyException) when (retry < 2) { }
            }
        }
    }

    // Cookie は同じホスト名でしか届かない（Pleasanter は Domain を付けない）。別ホストなら本人確認が常に失敗する。
    private static void WarnAccessRules(WebApplication app, BridgeOptions options)
    {
        var rules = options.ConnectionAccess;
        if (!rules.HasRules)
        {
            return;
        }

        app.Logger.LogInformation("許可・拒否リストが有効です（許可: テナント {AT}・組織 {AD}・グループ {AG}・利用者 {AU}、拒否: テナント {DT}・組織 {DD}・グループ {DG}・利用者 {DU}、グループ情報の保持 {Cache} 秒）。",
            rules.Allow.TenantIds.Count, rules.Allow.DeptIds.Count, rules.Allow.GroupIds.Count, rules.Allow.UserIds.Count,
            rules.Deny.TenantIds.Count, rules.Deny.DeptIds.Count, rules.Deny.GroupIds.Count, rules.Deny.UserIds.Count, rules.CacheSeconds);
        if (rules.Deny.TenantIds.Contains(options.TenantId))
        {
            app.Logger.LogWarning("ConnectionAccess の拒否にラッパーのテナント（TenantId）が入っています。全員が拒否されます。");
        }

        if (!rules.Allow.IsEmpty && rules.Allow.TenantIds.Count > 0 && !rules.Allow.TenantIds.Contains(options.TenantId)
            && rules.Allow.DeptIds.Count + rules.Allow.GroupIds.Count + rules.Allow.UserIds.Count == 0)
        {
            app.Logger.LogWarning("ConnectionAccess の許可にラッパーのテナント（TenantId）が入っていません。全員が拒否されます。");
        }
    }

    private static void WarnSessionConfiguration(WebApplication app, BridgeOptions options)
    {
        if (!options.UsesPleasanterSessionLogin)
        {
            return;
        }

        var issuerHost = new Uri(options.Issuer).Host;
        var publicHost = new Uri(options.PleasanterDisplayUrl).Host;
        if (!string.Equals(issuerHost, publicHost, StringComparison.OrdinalIgnoreCase))
        {
            app.Logger.LogWarning("Pleasanter 統合認証モードでは、Issuer のホスト（{IssuerHost}）と Pleasanter の公開ホスト（{PublicHost}）が"
                + "同じ名前でないと Cookie が届かず、本人確認が常に失敗します。同じホスト名でパスにより振り分けてください。"
                + "PleasanterUrl に内部の URL を指定する場合は PleasanterSession:PublicUrl に公開 URL を指定してください。", issuerHost, publicHost);
        }
    }

    // secret を渡すと機密クライアント（トークン・失効エンドポイントで client_secret_basic／client_secret_post の認証が必要）。
    // OpenIddict の CreateAsync／UpdateAsync は、シークレットをハッシュにしてから保存する（平文は保存しない）。PKCE はどちらも必須。
    // 動的登録（/connect/register）は secret を渡さず、常に公開クライアント。
    public static OpenIddictApplicationDescriptor DescribeClient(string id, string name, IEnumerable<string> redirects, string resource,
        string? secret = null)
    {
        var confidential = !string.IsNullOrEmpty(secret);
        var result = new OpenIddictApplicationDescriptor
        {
            ClientId = id, DisplayName = name, ClientType = confidential ? ClientTypes.Confidential : ClientTypes.Public,
            ClientSecret = confidential ? secret : null, ConsentType = ConsentTypes.Explicit
        };
        foreach (var uri in redirects)
        {
            result.RedirectUris.Add(new Uri(uri));
        }

        result.Permissions.UnionWith([Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
            Permissions.Endpoints.Revocation, Permissions.GrantTypes.AuthorizationCode, Permissions.GrantTypes.RefreshToken,
            Permissions.ResponseTypes.Code, Permissions.Prefixes.Scope + "mcp", Permissions.Prefixes.Resource + resource]);
        result.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        return result;
    }

    // 事前登録クライアントの種類とシークレット。メッセージにシークレットの値を含めない。
    internal static void ValidateClients(BridgeOptions options)
    {
        for (var i = 0; i < options.Clients.Count; i++)
        {
            var client = options.Clients[i];
            var type = (client.ClientType ?? "").Trim();
            if (type.Length == 0)
            {
                client.ClientType = type = OAuthClient.PublicType;
            }

            if (!type.Equals(OAuthClient.PublicType, StringComparison.OrdinalIgnoreCase)
                && !type.Equals(OAuthClient.ConfidentialType, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Clients:{i}:ClientType は public か confidential を指定してください（省略すると public）。");
            }

            if (client.IsConfidential && string.IsNullOrWhiteSpace(client.ClientSecret))
            {
                throw new InvalidOperationException(
                    $"Clients:{i}:ClientType が confidential のときは、クライアントシークレットを環境変数 MCP_GENERAL_Clients__{i}__ClientSecret で指定してください。");
            }

            if (!client.IsConfidential && !string.IsNullOrEmpty(client.ClientSecret))
            {
                throw new InvalidOperationException(
                    $"Clients:{i}:ClientSecret は ClientType が confidential のときだけ指定できます（public はシークレットを使いません）。");
            }
        }
    }

    private static void EnsureDistinct(X509Certificate2 current, X509Certificate2? previous, string purpose)
    {
        if (previous is null)
        {
            return;
        }

        if (string.Equals(current.Thumbprint, previous.Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{purpose}の旧世代に現行と同じ証明書は指定できません。");
        }

        // OpenIddict は有効期限が遅い証明書を先頭にして署名・暗号化に使う。旧世代が現行より遅いと、新しい署名が旧世代になる。
        if (previous.NotAfter.ToUniversalTime() >= current.NotAfter.ToUniversalTime())
        {
            throw new InvalidOperationException($"{purpose}の旧世代の有効期限は現行より前でなければなりません。現行と旧世代の指定が逆でないか確認してください。");
        }
    }

    // 接続先 1 つ分の LDAP の認証器。方式は接続先ごとの DsProvider で選ぶ。
    private static ILdapAuthenticator CreateLdapAuthenticator(IServiceProvider provider, PasswordLdapOptions server)
    {
        if (!server.UsesAdsi)
        {
            return new NovellLdapAuthenticator(server.ToConnectionSettings(), provider.GetRequiredService<ILogger<NovellLdapAuthenticator>>());
        }

        // 起動時の検査で Windows 以外は拒否している。
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("ADSI 方式は Windows 専用です。");
        }

        return new AdsiLdapAuthenticator(server, new SystemAdsiDirectory(server), provider.GetRequiredService<ILogger<AdsiLdapAuthenticator>>());
    }

    internal static X509Certificate2 LoadCertificate(string path, string base64, string password, string root, string purpose,
        bool requireValidPeriod = true)
    {
        var fromFile = !string.IsNullOrWhiteSpace(path);
        var fromSecret = !string.IsNullOrWhiteSpace(base64);
        if (fromFile == fromSecret)
        {
            throw new InvalidOperationException($"本番の{purpose}証明書は Path または Base64 のどちらか一方を設定してください。");
        }

        X509Certificate2 certificate;
        byte[]? pfx = null;
        try
        {
            // Key Vault 参照の解決は App Service に任せる。秘密鍵をディスクへエクスポートしない。
            if (fromSecret)
            {
                pfx = Convert.FromBase64String(base64);
                certificate = X509CertificateLoader.LoadPkcs12(pfx, password, CertificateLoader.PfxKeyStorageFlags);
            }
            else
            {
                certificate = X509CertificateLoader.LoadPkcs12FromFile(Path.GetFullPath(path, root), password,
                    CertificateLoader.PfxKeyStorageFlags);
            }
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or IOException or ArgumentException)
        {
            // 証明書本体・パスワードや、それらを含み得る元の例外をログへ出さない。
            throw new InvalidOperationException($"{purpose}証明書を読み込めません。PFX、パスワード、Key Vault 参照の解決状態を確認してください。");
        }
        finally
        {
            if (pfx is not null)
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
        if (!certificate.HasPrivateKey || (requireValidPeriod && (certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow
            || certificate.NotBefore.ToUniversalTime() > DateTime.UtcNow)))
        {
            certificate.Dispose();
            throw new InvalidOperationException($"{purpose}証明書の秘密鍵と有効期限を確認してください。");
        }
        return certificate;
    }

    // 公開 MCP エンドポイントのパス。/ で始まり、安全なセグメントだけ（末尾の / なし）。ラッパー自身のパスと重ならない。
    private static void ValidateMcpPath(BridgeOptions options)
    {
        if (options.McpPath == "/")
        {
            return;
        }

        if (!System.Text.RegularExpressions.Regex.IsMatch(options.McpPath, "^(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$"))
        {
            throw new InvalidOperationException("McpPath には / または、英数字と . _ ~ - のセグメントを / で区切ったパスを指定してください（例 /wrapper/mcp）。");
        }

        var first = options.McpPath.Split('/', StringSplitOptions.RemoveEmptyEntries)[0];
        if (first is "connect" or "account" or "health")
        {
            throw new InvalidOperationException("McpPath は、ラッパーの OAuth・画面・ヘルスチェックのパス（/connect・/account・/health）の下には置けません。");
        }
    }

    private static void ValidateMcpRateLimit(BridgeOptions options)
    {
        var problems = options.McpRateLimit.Validate().ToList();
        // グループの所属は要求ごとに DB から読まない（許可・拒否リストと同じ保持を使う）。保持なしだと流量制限のために問い合わせが増える。
        if (options.McpRateLimit.Overrides.UsesGroups && options.ConnectionAccess.CacheSeconds <= 0)
        {
            problems.Add("McpRateLimit:Overrides:Groups を使うには、グループの所属の保持（許可・拒否リストの CacheSeconds を 1 以上）が必要です。");
        }
        if (problems.Count > 0)
        {
            throw new InvalidOperationException("McpRateLimit の設定が不正です: " + string.Join(" ", problems));
        }
    }

    private static void ValidateAccessRules(BridgeOptions options)
    {
        var problems = options.ConnectionAccess.Validate();
        if (problems.Count > 0)
        {
            throw new InvalidOperationException("ConnectionAccess の設定が不正です: " + string.Join(" ", problems));
        }
    }

    // TOTP（API キーモードの 2 段階目。#298）の組み合わせ検査。Required のときは、2 段階目を通らずに入れる経路を残さない。
    private static void ValidateTotp(BridgeOptions options)
    {
        options.Totp.Validate();
        if (options.PasswordLogin.Totp.Enabled && !options.UsesPasswordLogin)
        {
            throw new InvalidOperationException("PasswordLogin:Totp:Enabled は ID／パスワードモード（LoginModes の Password）の 2 段階認証です。LoginModes に Password を含めてください。");
        }

        if (options.Windows.Totp.Enabled && !options.UsesWindowsLogin)
        {
            throw new InvalidOperationException("Windows:Totp:Enabled は Windows ログインモード（LoginModes の Windows）の 2 段階認証です。LoginModes に Windows を含めてください。");
        }

        if (options.Windows.Totp.AllowUnregistered && !options.Windows.Totp.Enabled)
        {
            throw new InvalidOperationException("Windows:Totp:AllowUnregistered を true にするときは Windows:Totp:Enabled も true にしてください。");
        }

        if (!options.Totp.Enabled)
        {
            return;
        }

        if (!options.UsesApiKeyLogin)
        {
            throw new InvalidOperationException("Totp:Enabled は API キーモード（LoginModes の ApiKey）の 2 段階認証です。LoginModes に ApiKey を含めてください。");
        }

        if (options.Totp.Required)
        {
            var others = options.LoginModes.Where(x => !x.Equals(BridgeOptions.ApiKeyMode, StringComparison.OrdinalIgnoreCase)).ToList();
            if (others.Count > 0 || options.Admin.Enabled || options.IdentityProviders.Count > 0)
            {
                throw new InvalidOperationException("Totp:Required を true にすると、2 段階認証を通らない経路が残るため、LoginModes は ApiKey だけにしてください"
                    + "（Password・PleasanterSession・Oidc・Saml・Windows・Passkey、IdentityProviders で追加した IdP、およびそれを前提にする Admin は併用できません）。");
            }
        }
    }

    private static void ValidateLoginModes(BridgeOptions options)
    {
        foreach (var mode in options.LoginModes)
        {
            if (!mode.Equals(BridgeOptions.ApiKeyMode, StringComparison.OrdinalIgnoreCase)
                && !mode.Equals(BridgeOptions.PleasanterSessionMode, StringComparison.OrdinalIgnoreCase)
                && !mode.Equals(BridgeOptions.IdPassMode, StringComparison.OrdinalIgnoreCase)
                && !mode.Equals(BridgeOptions.OidcMode, StringComparison.OrdinalIgnoreCase)
                && !mode.Equals(BridgeOptions.WindowsMode, StringComparison.OrdinalIgnoreCase)
                && !mode.Equals(BridgeOptions.SamlMode, StringComparison.OrdinalIgnoreCase)
                && !mode.Equals(BridgeOptions.PasskeyMode, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("LoginModes は ApiKey、PleasanterSession、Password、Oidc、Windows、Saml、Passkey のいずれかを指定してください。");
            }
        }

        if (options.LoginModes.Select(x => x.ToUpperInvariant()).Distinct().Count() != options.LoginModes.Count)
        {
            throw new InvalidOperationException("LoginModes に同じモードを重複して指定できません。");
        }

        if (options.UsesPasswordLogin)
        {
            options.PasswordLogin.Validate();
        }

        if (options.UsesPasskeyLogin)
        {
            options.PasskeyLogin.Validate(options.Issuer);
        }

        if (!options.UsesPleasanterSessionLogin)
        {
            if (options.PleasanterSession.AllowCreateApiKey)
            {
                throw new InvalidOperationException("PleasanterSession:AllowCreateApiKey は LoginModes に PleasanterSession を含めたときだけ指定できます。");
            }

            return;
        }

        var session = options.PleasanterSession;
        if (!System.Text.RegularExpressions.Regex.IsMatch(session.CookieName, "^[A-Za-z0-9._-]{1,64}$"))
        {
            throw new InvalidOperationException("PleasanterSession の CookieName は英数字と . _ - の 64 文字以内で指定してください。");
        }

        // ReturnUrl に付けるのは同一ホストのパスだけ。絶対 URL・// 始まり・クエリは受け付けない。
        if (!session.LoginPath.StartsWith('/') || session.LoginPath.StartsWith("//") || session.LoginPath.Contains('?')
            || session.LoginPath.Contains('#') || session.LoginPath.Contains('\\') || session.LoginPath.Any(char.IsControl))
        {
            throw new InvalidOperationException("PleasanterSession の LoginPath は / で始まる同一ホストのパスを指定してください。");
        }

        if (session.TimeoutSeconds is < 1 or > 60)
        {
            throw new InvalidOperationException("PleasanterSession の TimeoutSeconds は 1～60 で設定してください。");
        }
    }

    // SessionLink の設定。接続先は ValidateUrl で検証済み（HTTPS、または開発用のループバック・明示したコンテナ間の HTTP）なので、
    // HTTP のときだけ SessionLink の HTTP の許可を立てる。CookieName・TimeoutSeconds は検証済みの PleasanterSession の値。
    internal static PleasanterSsoOptions SsoOptions(BridgeOptions options)
    {
        var url = new Uri(options.PleasanterUrl);
        return new PleasanterSsoOptions
        {
            BaseUrl = url,
            CookieName = options.PleasanterSession.CookieName,
            Timeout = TimeSpan.FromSeconds(Math.Clamp(options.PleasanterSession.TimeoutSeconds, 1, 60)),
            AllowInternalHttp = url.Scheme == Uri.UriSchemeHttp
        };
    }

    // 信頼できるプロキシ経由で得た利用者の IP。信頼するプロキシがなければ渡さない（Pleasanter の IP 制限の評価に使われる）。
    internal static System.Net.IPAddress? TrustedClientIp(BridgeOptions options, HttpContext context)
    {
        if (!options.UsesTrustedProxy || context.Connection.RemoteIpAddress is not { } address)
        {
            return null;
        }

        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    // コンテナ間の HTTP として許す接続先。ループバック、プライベート・リンクローカルの IP、ドットを含まない名前（Docker・Kubernetes のサービス名）、
    // .internal・.local・.localhost・.svc・.cluster.local で終わる名前に限る。公開の名前や IP は許可しない。
    internal static bool IsInternalHost(Uri uri)
    {
        if (uri.IsLoopback)
        {
            return true;
        }

        if (System.Net.IPAddress.TryParse(uri.Host.Trim('[', ']'), out var address))
        {
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }

            if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                return address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal;
            }

            var bytes = address.GetAddressBytes();
            return bytes[0] == 10 || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) || (bytes[0] == 192 && bytes[1] == 168)
                || (bytes[0] == 169 && bytes[1] == 254);
        }

        var host = uri.IdnHost.ToLowerInvariant();
        return !host.Contains('.') || new[] { ".internal", ".local", ".localhost", ".svc", ".cluster.local" }.Any(host.EndsWith);
    }

    private static string ValidateUrl(string value, bool allowHttp, bool allowInternalHttp = false)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment)
            || (uri.Scheme != "https" && !(allowHttp && uri.Scheme == "http" && uri.IsLoopback)
                && !(allowInternalHttp && uri.Scheme == "http" && IsInternalHost(uri))))
        {
            throw new InvalidOperationException("接続 URL は HTTPS URL が必要です。HTTP はローカル開発専用です（コンテナ間の HTTP は PleasanterSession:AllowInternalHttp と内部ホストの指定が必要です）。");
        }
        // redirect URI は完全一致が必要なため、この補完の対象にしない。
        return value.EndsWith('/') ? value : value + "/";
    }

    private static void ValidateRedirect(string value, bool allowHttp)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment)
            || (uri.Scheme != "https" && !(allowHttp && uri.Scheme == "http" && uri.IsLoopback)))
        {
            throw new InvalidOperationException("redirect URI は HTTPS の完全一致で登録してください。");
        }
    }
}
