using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// トークン寿命の設定（#393）の試験。
public sealed partial class BridgeFlowTests
{
    private static async Task<(int ExpiresIn, TimeSpan RefreshLifetime)> LifetimesAsync(Action<BridgeOptions>? configure)
    {
        using var factory = new BridgeFactory(configure: configure);
        using var browser = factory.Browser();
        var code = await GetCodeAsync(browser);
        var response = await ExchangeAsync(browser, code, Verifier);
        var payload = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, payload);
        var expiresIn = JsonDocument.Parse(payload).RootElement.GetProperty("expires_in").GetInt32();

        await using var scope = factory.Services.CreateAsyncScope();
        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>();
        var seen = new List<string?>();
        await foreach (var token in manager.ListAsync())
        {
            seen.Add(await manager.GetTypeAsync(token));
            if (await manager.GetTypeAsync(token) == OpenIddictConstants.TokenTypeIdentifiers.RefreshToken)
            {
                var created = await manager.GetCreationDateAsync(token);
                var expires = await manager.GetExpirationDateAsync(token);
                return (expiresIn, expires!.Value - created!.Value);
            }
        }

        throw new InvalidOperationException("リフレッシュトークンが見つかりません: " + string.Join(",", seen));
    }

    [Fact]
    public async Task トークン寿命は既定でアクセス15分とリフレッシュ1日()
    {
        var (expiresIn, refresh) = await LifetimesAsync(null);
        Assert.InRange(expiresIn, 899, 900);
        Assert.Equal(TimeSpan.FromDays(1), refresh);
    }

    [Fact]
    public async Task トークン寿命は設定値に従う()
    {
        var (expiresIn, refresh) = await LifetimesAsync(o => { o.AccessTokenMinutes = 30; o.RefreshTokenDays = 7; });
        Assert.InRange(expiresIn, 1799, 1800);
        Assert.Equal(TimeSpan.FromDays(7), refresh);
    }

    [Theory]
    [InlineData(0, 1, "AccessTokenMinutes")]
    [InlineData(1441, 1, "AccessTokenMinutes")]
    [InlineData(15, 0, "RefreshTokenDays")]
    [InlineData(15, 91, "RefreshTokenDays")]
    public void トークン寿命が範囲外なら起動時の検査で拒否する(int minutes, int days, string name)
    {
        var ex = Assert.Throws<InvalidOperationException>(() =>
            BridgeSetup.ValidateTokenLifetimes(new BridgeOptions { AccessTokenMinutes = minutes, RefreshTokenDays = days }));
        Assert.Contains(name, ex.Message);
        BridgeSetup.ValidateTokenLifetimes(new BridgeOptions { AccessTokenMinutes = 1, RefreshTokenDays = 90 });
        BridgeSetup.ValidateTokenLifetimes(new BridgeOptions { AccessTokenMinutes = 1440, RefreshTokenDays = 1 });
    }

    [Fact]
    public void 範囲外の寿命で起動に失敗する()
    {
        using var factory = new BridgeFactory(configure: o => o.RefreshTokenDays = 91);
        var ex = Assert.ThrowsAny<Exception>(() => factory.Browser());
        Assert.Contains("RefreshTokenDays", ex.ToString());
    }
}
