using Microsoft.AspNetCore.Authentication.Negotiate;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// Windows ログインモード（統合 Windows 認証。#314）の組み込み。
// Kestrel 直下では Microsoft.AspNetCore.Authentication.Negotiate（Microsoft、MIT）を登録する。
// IIS 配下では登録しない（IIS が接続の情報を持たないため、Negotiate は要求ごとに例外になる）。IIS が登録する Windows スキームを使う。
// どちらも、本人確認を要求するのは /account/windows/return だけ（/connect/token と MCP の通信には使わない）。
public static class WindowsLoginSetup
{
    public static void AddWindowsLogin(this WebApplicationBuilder builder, BridgeOptions options)
    {
        if (options.Windows.EffectiveProvider() == WindowsLoginProvider.Iis)
        {
            return;
        }

        // 既定のスキームにはしない（/mcp などの認証は OpenIddict のままで、Negotiate は return の中で明示して呼ぶ）。
        builder.Services.AddAuthentication().AddNegotiate(NegotiateDefaults.AuthenticationScheme, _ => { });
    }
}
