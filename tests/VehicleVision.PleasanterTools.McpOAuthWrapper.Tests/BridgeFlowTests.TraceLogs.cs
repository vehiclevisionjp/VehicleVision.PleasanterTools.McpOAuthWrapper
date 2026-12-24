using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 秘密がログに出ないことを確かめる試験の、ログの共通の設定（#436）。
public sealed partial class BridgeFlowTests
{
    // 詳細ログを集める区分。設定で水準を指定している区分は、全体の指定より強いので、区分ごとに Trace にする。
    private static readonly string[] FrameworkLogCategories = ["Microsoft.AspNetCore", "OpenIddict"];

    private static void AddTraceLogs(IServiceCollection services, CapturingLogs logs)
        => services.AddLogging(b =>
        {
            b.AddProvider(logs);
            b.AddFilter(null, LogLevel.Trace);
            foreach (var category in FrameworkLogCategories)
            {
                b.AddFilter<CapturingLogs>(category, LogLevel.Trace);
            }
        });

    // 対象の区分の詳細ログが集まっていないと、「秘密がない」の確認が意味を持たない。
    private static void AssertFrameworkDetailCollected(CapturingLogs logs, params string[] categories)
    {
        foreach (var category in categories.Length == 0 ? FrameworkLogCategories : categories)
        {
            Assert.Contains(logs.Levels, x => x.Category.StartsWith(category, StringComparison.Ordinal) && x.Level <= LogLevel.Debug);
        }
    }
}
