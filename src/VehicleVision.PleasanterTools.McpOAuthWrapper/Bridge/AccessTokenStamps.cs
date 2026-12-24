using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using OpenIddict.Server;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 署名付き JWT のアクセストークン（#429）は、クライアントが中身を読める。API キーの再発行を検知するための指紋
/// （api_key_stamp・key_owner_stamp）は、ラッパーだけが読める形に保護して、別の名前の claim に載せ替える。
/// 不透明トークン、認可コード、更新トークンは中身を読めないので、従来のまま。
/// </summary>
public sealed class AccessTokenStamps(IDataProtectionProvider protection)
{
    private const string Suffix = "_protected";
    private static readonly string[] Names = ["api_key_stamp", "key_owner_stamp"];
    private readonly IDataProtector protector = protection.CreateProtector("McpBridge.AccessTokenStamp.v1");

    /// <summary>アクセストークンに載せる直前に、指紋を保護した claim へ置き換える。更新トークン側の claim は変えない。</summary>
    public void Protect(ClaimsPrincipal principal)
    {
        var identity = (ClaimsIdentity)principal.Identity!;
        foreach (var name in Names)
        {
            foreach (var claim in identity.FindAll(name).ToList())
            {
                var replacement = new Claim(name + Suffix, protector.Protect(claim.Value));
                foreach (var property in claim.Properties)
                {
                    replacement.Properties[property.Key] = property.Value;
                }

                identity.RemoveClaim(claim);
                identity.AddClaim(replacement);
            }
        }
    }

    /// <summary>指紋を読む。平文（不透明トークン・直接接続）と保護した形（JWT）の両方を受ける。読めなければ null。</summary>
    public string? Read(ClaimsPrincipal principal, string name)
    {
        if (principal.FindFirstValue(name) is { } plain)
        {
            return plain;
        }

        if (principal.FindFirstValue(name + Suffix) is not { } value)
        {
            return null;
        }

        try
        {
            return protector.Unprotect(value);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    public sealed class Handler(AccessTokenStamps stamps) : IOpenIddictServerHandler<OpenIddictServerEvents.ProcessSignInContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; }
            = OpenIddictServerHandlerDescriptor.CreateBuilder<OpenIddictServerEvents.ProcessSignInContext>()
                .UseSingletonHandler<Handler>()
                // アクセストークン用の principal ができたあと、トークンを作る前。
                .SetOrder(OpenIddictServerHandlers.GenerateAccessToken.Descriptor.Order - 500)
                .Build();

        public ValueTask HandleAsync(OpenIddictServerEvents.ProcessSignInContext context)
        {
            if (context.AccessTokenPrincipal is { } principal)
            {
                stamps.Protect(principal);
            }

            return ValueTask.CompletedTask;
        }
    }
}
