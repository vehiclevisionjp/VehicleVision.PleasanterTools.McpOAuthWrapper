using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 試験用の最小の OIDC の IdP（認可コード + PKCE）。実際の IdP（Keycloak など）の確認は _development/tests/idp-mode で行う。
// 失敗系（署名不正・期限切れ・発行者／宛先／nonce の不一致・鍵のローテーション）を、設定を変えて再現するために使う。
public sealed class FakeIdp : IAsyncDisposable
{
    public const string ClientId = "wrapper-client";
    public const string ClientSecret = "idp-test-secret";

    private readonly WebApplication app;
    private readonly ConcurrentDictionary<string, CodeRecord> codes = new();
    private readonly Dictionary<string, RSA> keys = new() { ["k1"] = RSA.Create(2048) };

    public string Authority { get; private set; } = "";
    // 登録しているリダイレクト URI（完全一致）。空なら検査しない。
    public string? RegisteredRedirectUri { get; set; }
    public string Subject { get; set; } = "alice";
    public Dictionary<string, object> ExtraClaims { get; } = [];
    public string? IssuerOverride { get; set; }
    public string? AudienceOverride { get; set; }
    public string[]? AudiencesOverride { get; set; }
    public string? NonceOverride { get; set; }
    public int ExpiresInSeconds { get; set; } = 300;
    public string SigningKid { get; set; } = "k1";
    public bool SignWithUnpublishedKey { get; set; }
    public HashSet<string> PublishedKids { get; } = ["k1"];
    public bool RequirePkce { get; set; } = true;
    public ConcurrentQueue<Dictionary<string, string>> AuthorizeRequests { get; } = [];
    public ConcurrentQueue<Dictionary<string, string>> TokenRequests { get; } = [];
    public int DiscoveryRequests;
    public int JwksRequests;

    private FakeIdp(WebApplication app)
    {
        this.app = app;
    }

    public static async Task<FakeIdp> StartAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        var app = builder.Build();
        var idp = new FakeIdp(app);
        app.MapGet("/.well-known/openid-configuration", () =>
        {
            Interlocked.Increment(ref idp.DiscoveryRequests);
            return Results.Json(new Dictionary<string, object>
            {
                ["issuer"] = idp.Authority,
                ["authorization_endpoint"] = idp.Authority + "/authorize",
                ["token_endpoint"] = idp.Authority + "/token",
                ["jwks_uri"] = idp.Authority + "/jwks",
                ["response_types_supported"] = new[] { "code" },
                ["subject_types_supported"] = new[] { "public" },
                ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
                ["code_challenge_methods_supported"] = new[] { "S256" },
                ["token_endpoint_auth_methods_supported"] = new[] { "client_secret_post" }
            });
        });
        // 探索の取得をリダイレクトで別の場所へ誘導する IdP（ラッパーは従わない）。
        app.MapGet("/redirect-me/.well-known/openid-configuration", () => Results.Redirect("/.well-known/openid-configuration"));
        app.MapGet("/jwks", () =>
        {
            Interlocked.Increment(ref idp.JwksRequests);
            return Results.Json(new
            {
                keys = idp.keys.Where(k => idp.PublishedKids.Contains(k.Key)).Select(k =>
                {
                    var parameters = k.Value.ExportParameters(false);
                    return new Dictionary<string, string>
                    {
                        ["kty"] = "RSA", ["use"] = "sig", ["alg"] = "RS256", ["kid"] = k.Key,
                        ["n"] = Base64UrlEncoder.Encode(parameters.Modulus!), ["e"] = Base64UrlEncoder.Encode(parameters.Exponent!)
                    };
                })
            });
        });
        app.MapGet("/authorize", (HttpContext context) =>
        {
            var query = context.Request.Query.ToDictionary(x => x.Key, x => x.Value.ToString());
            idp.AuthorizeRequests.Enqueue(query);
            if (query.GetValueOrDefault("client_id") != ClientId || query.GetValueOrDefault("response_type") != "code"
                || (idp.RegisteredRedirectUri is not null && query.GetValueOrDefault("redirect_uri") != idp.RegisteredRedirectUri))
            {
                return Results.BadRequest("invalid_request");
            }

            if (idp.RequirePkce && query.GetValueOrDefault("code_challenge_method") != "S256")
            {
                return Results.BadRequest("pkce_required");
            }

            var code = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            idp.codes[code] = new CodeRecord(query.GetValueOrDefault("nonce", ""), query.GetValueOrDefault("code_challenge", ""),
                query["redirect_uri"], idp.Subject);
            var target = query["redirect_uri"] + (query["redirect_uri"].Contains('?') ? "&" : "?") + "code=" + code
                + "&state=" + Uri.EscapeDataString(query.GetValueOrDefault("state", "")) + "&iss=" + Uri.EscapeDataString(idp.Authority);
            return Results.Redirect(target);
        });
        app.MapPost("/token", async (HttpContext context) =>
        {
            var form = (await context.Request.ReadFormAsync()).ToDictionary(x => x.Key, x => x.Value.ToString());
            idp.TokenRequests.Enqueue(form);
            if (form.GetValueOrDefault("client_id") != ClientId || form.GetValueOrDefault("client_secret") != ClientSecret
                || !idp.codes.TryRemove(form.GetValueOrDefault("code", ""), out var record)
                || record.RedirectUri != form.GetValueOrDefault("redirect_uri"))
            {
                return Results.Json(new { error = "invalid_grant" }, statusCode: 400);
            }

            if (idp.RequirePkce)
            {
                var expected = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(form.GetValueOrDefault("code_verifier", ""))));
                if (record.Challenge != expected)
                {
                    return Results.Json(new { error = "invalid_grant" }, statusCode: 400);
                }
            }

            return Results.Json(new Dictionary<string, object>
            {
                ["token_type"] = "Bearer", ["access_token"] = "idp-access-token-value", ["expires_in"] = 300,
                ["id_token"] = idp.CreateIdToken(record)
            });
        });
        await app.StartAsync();
        idp.Authority = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First().TrimEnd('/');
        return idp;
    }

    // 公開鍵の一覧に載せる新しい鍵を作る（鍵のローテーションの試験用）。
    public void AddKey(string kid)
    {
        keys[kid] = RSA.Create(2048);
    }

    private string CreateIdToken(CodeRecord record)
    {
        var now = DateTime.UtcNow;
        var expires = now.AddSeconds(ExpiresInSeconds);
        var claims = new Dictionary<string, object> { ["sub"] = record.Subject, ["nonce"] = NonceOverride ?? record.Nonce };
        foreach (var extra in ExtraClaims)
        {
            claims[extra.Key] = extra.Value;
        }

        if (AudiencesOverride is not null)
        {
            claims["aud"] = AudiencesOverride;
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = IssuerOverride ?? Authority,
            Audience = AudiencesOverride is null ? AudienceOverride ?? ClientId : null,
            Claims = claims,
            IssuedAt = now,
            NotBefore = expires < now ? expires.AddMinutes(-10) : now.AddSeconds(-1),
            Expires = expires,
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(SignWithUnpublishedKey ? RSA.Create(2048) : keys[SigningKid]) { KeyId = SigningKid },
                SecurityAlgorithms.RsaSha256)
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    // /mcp へ直接渡すアクセストークン（#431）。クレームは呼び出し側が足す。
    public string CreateAccessToken(string audience, Dictionary<string, object>? claims = null, string? issuer = null,
        int expiresInSeconds = 300, bool unpublishedKey = false, bool symmetric = false, bool unsigned = false)
    {
        var now = DateTime.UtcNow;
        var expires = now.AddSeconds(expiresInSeconds);
        var all = new Dictionary<string, object> { ["sub"] = Subject, ["preferred_username"] = Subject };
        foreach (var extra in claims ?? [])
        {
            all[extra.Key] = extra.Value;
        }

        var key = unpublishedKey ? RSA.Create(2048) : keys[SigningKid];
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer ?? Authority,
            Audience = audience,
            Claims = all,
            IssuedAt = now,
            NotBefore = expires < now ? expires.AddMinutes(-10) : now.AddSeconds(-1),
            Expires = expires,
            SigningCredentials = unsigned ? null
                : symmetric ? new SigningCredentials(new SymmetricSecurityKey(new byte[64]) { KeyId = SigningKid }, SecurityAlgorithms.HmacSha256)
                : new SigningCredentials(new RsaSecurityKey(key) { KeyId = SigningKid }, SecurityAlgorithms.RsaSha256)
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    public async ValueTask DisposeAsync()
    {
        await app.StopAsync();
        await app.DisposeAsync();
        foreach (var key in keys.Values)
        {
            key.Dispose();
        }
    }

    private sealed record CodeRecord(string Nonce, string Challenge, string RedirectUri, string Subject);
}
