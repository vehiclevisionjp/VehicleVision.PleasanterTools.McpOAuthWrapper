using System.Net;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

internal static class PleasanterSessionPolicy
{
    internal static async Task<bool> AllowsAsync(BridgeOptions bridge, PleasanterSsoClient client,
        IEnumerable<string> cookies, SessionResult session, IPAddress? trustedIp, CancellationToken cancellationToken)
    {
        var settings = bridge.PleasanterSession;
        if (settings.LoginPolicy is null && !settings.RequireTenantManager
            && !settings.TenantManagerOrLoginPolicy && settings.PrivilegedUsers.Count == 0)
        {
            return true;
        }

        if (session.Status != SessionCheck.Verified || session.TenantId != bridge.TenantId)
        {
            return false;
        }

        if (settings.PrivilegedTenantId == bridge.TenantId
            && settings.PrivilegedUsers.Contains(session.LoginId, StringComparer.Ordinal))
        {
            return true;
        }

        if (settings.RequireTenantManager && (session.TenantManager != true || settings.TenantManagerOrLoginPolicy))
        {
            return false;
        }

        if (settings.TenantManagerOrLoginPolicy && session.TenantManager == true)
        {
            return true;
        }

        return settings.LoginPolicy is { } policy
            ? (await client.EvaluateLoginPolicyAsync(cookies, bridge.TenantId, session, policy, trustedIp, cancellationToken)).Allowed
            : !settings.TenantManagerOrLoginPolicy;
    }
}
