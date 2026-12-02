using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

public sealed partial class BridgeFlowTests
{
    [Theory]
    [InlineData("/mcp")]
    [InlineData("/gateway/mcp")]
    public async Task ホストがPathBaseを復元しても401に探索先を含める(string mcpPath)
    {
        using var factory = new BridgeFactory(issuer: SubIssuer,
            configure: options =>
            {
                options.AllowIssuerSubPath = true;
                options.McpPath = mcpPath;
            },
            configureServices: services => services.AddTransient<IStartupFilter>(_ => new HostPathBaseFilter()));
        using var browser = factory.Browser();
        using var response = await browser.PostAsync(Sub + mcpPath,
            new StringContent("{}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var challenge = string.Join(" ", response.Headers.WwwAuthenticate.Select(value => value.ToString()));
        Assert.Contains("resource_metadata=\"http://localhost/wrapper/.well-known/oauth-protected-resource\"", challenge);
        Assert.Contains("scope=\"mcp\"", challenge);
    }

    private sealed class HostPathBaseFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            // IIS 統合と同じく、ホストの PathBase は下流処理の完了後に元へ戻る。
            app.UsePathBase(Sub);
            next(app);
        };
    }
}
