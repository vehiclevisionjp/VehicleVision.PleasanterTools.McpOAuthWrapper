using System.Security.Claims;
using System.Globalization;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

internal sealed class AdminAuthenticationHandler(IOptionsMonitor<AuthenticationSchemeOptions> schemeOptions,
    ILoggerFactory logger, UrlEncoder encoder, BridgeOptions bridge, IPleasanterSessionVerifier verifier,
    IPleasanterUserStore users, IAccessGate access) : AuthenticationHandler<AuthenticationSchemeOptions>(schemeOptions, logger, encoder)
{
    internal const string SchemeName = "McpBridge.PleasanterAdmin";
    private bool _notLoggedIn;

    private string? Client => Request.RouteValues["client"] as string;
    private bool IsAvailable => bridge.Admin.Enabled && (Client is null
        || bridge.Admin.EnableConnectorExport && Client is ("claude-code" or "claude" or "chatgpt"));

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!IsAvailable)
        {
            return AuthenticateResult.NoResult();
        }
        var cookie = PleasanterSessionCookies.Select(Request.Headers.Cookie.Select(value => value ?? ""), bridge.PleasanterSession.CookieName);
        if (cookie is null)
        {
            _notLoggedIn = true;
            return AuthenticateResult.NoResult();
        }
        string? clientIp = null;
        if (bridge.UsesTrustedProxy && Context.Connection.RemoteIpAddress is { } address)
        {
            clientIp = (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
        }
        var cancellationToken = Context.RequestAborted;
        var session = await verifier.VerifyAsync(cookie, clientIp, cancellationToken);
        _notLoggedIn = session.Status == SessionCheck.NotLoggedIn;
        if (session.Status != SessionCheck.Verified
            || !bridge.Admin.IncludeTenantManagers && !bridge.Admin.AllowedUserIds.Contains(session.UserId)
            || session.TenantId is { } tenantId && tenantId != bridge.TenantId)
        {
            return AuthenticateResult.NoResult();
        }
        var user = bridge.Admin.UsesTenantManagerCondition
            ? await users.FindByIdWithTenantManagerAsync(bridge.TenantId, session.UserId, cancellationToken)
            : await users.FindByIdAsync(bridge.TenantId, session.UserId, cancellationToken);
        if (user is null || !user.CanUseApi(bridge.DatabaseNow)
            || !string.Equals(user.LoginId, session.LoginId, StringComparison.OrdinalIgnoreCase)
            || !bridge.Admin.Allows(user)
            || !(await access.CheckAsync(user, user, cancellationToken)).IsAllowed)
        {
            return AuthenticateResult.NoResult();
        }
        var identity = new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, session.UserId.ToString(CultureInfo.InvariantCulture))], SchemeName);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (!IsAvailable)
        {
            Response.StatusCode = StatusCodes.Status404NotFound;
        }
        else if (_notLoggedIn && HttpMethods.IsGet(Request.Method) && Client is null && !Request.Query.ContainsKey("returned"))
        {
            var returnPath = Request.PathBase.Add(new PathString("/account/admin")).ToUriComponent() + "?returned=true";
            Response.Redirect(QueryHelpers.AddQueryString(bridge.PleasanterSession.LoginPath, "ReturnUrl", returnPath));
        }
        else
        {
            Response.StatusCode = StatusCodes.Status403Forbidden;
        }
        return Task.CompletedTask;
    }
}
