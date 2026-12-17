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
        // 資格情報が示されたのに検証に失敗した（パスワード違いなど）場合は、拒否として残す（総当たりが見えるように）。
        // 資格情報を求める最初の 401 はこのイベントを通らず、拒否として数えない。例外のメッセージは記録しない（分類だけ）。
        builder.Services.AddAuthentication().AddNegotiate(NegotiateDefaults.AuthenticationScheme, o => o.Events = new NegotiateEvents
        {
            OnAuthenticationFailed = context =>
            {
                context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Windows")
                    .LogInformation("Windows ログインを拒否しました（分類 資格情報の検証に失敗、{Type}、接続元 {Ip}）。",
                        context.Exception.GetType().Name, context.HttpContext.Connection.RemoteIpAddress);
                return Task.CompletedTask;
            }
        });
    }
}
