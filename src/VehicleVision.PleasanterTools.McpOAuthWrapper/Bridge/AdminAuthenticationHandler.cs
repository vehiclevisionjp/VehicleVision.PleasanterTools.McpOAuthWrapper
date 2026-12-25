using System.Security.Claims;
using System.Globalization;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

internal sealed class AdminAuthenticationHandler(IOptionsMonitor<AuthenticationSchemeOptions> schemeOptions,
    ILoggerFactory logger, UrlEncoder encoder, BridgeOptions bridge, PleasanterSsoClient sso,
    IPleasanterUserStore users, IAccessGate access, AccessGate evaluator, ContractIpRestriction contractIp) : AuthenticationHandler<AuthenticationSchemeOptions>(schemeOptions, logger, encoder)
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
        // Cookie の選別（認証 Cookie だけ）と本人確認は SessionLink。認証 Cookie がなければ Pleasanter を呼ばずに未ログインを返す。
        var cancellationToken = Context.RequestAborted;
        var cookies = Request.Headers.Cookie.Select(value => value ?? "").ToArray();
        var trustedIp = BridgeSetup.TrustedClientIp(bridge, Context);
        var session = await sso.VerifyAsync(cookies, trustedIp, cancellationToken);
        _notLoggedIn = session.Status == SessionCheck.NotLoggedIn;
        if (session.Status != SessionCheck.Verified
            || session.TenantId is { } tenantId && tenantId != bridge.TenantId
            || !await PleasanterSessionPolicy.AllowsAsync(bridge, sso, cookies, session, trustedIp, cancellationToken))
        {
            return AuthenticateResult.NoResult();
        }
        var rules = bridge.Admin.AccessRules;
        var user = await users.FindForAccessRulesAsync(bridge.TenantId, session.UserId,
            rules.NeedsDeptColumn, rules.UsesTenantManagers, cancellationToken);
        if (user is null || !user.CanUseApi(bridge.DatabaseNow)
            || !string.Equals(user.LoginId, session.LoginId, StringComparison.OrdinalIgnoreCase)
            || !(await evaluator.EvaluateAsync(user, [rules], cancellationToken))[0].IsAllowed
            || !(await access.CheckAsync(user, cancellationToken)).IsAllowed
            || await contractIp.CheckAsync(user.UserId, Context.Connection.RemoteIpAddress, "admin", cancellationToken)
                != ContractIpVerdict.Allowed)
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
