using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 設定の型違いで、構成バインダーの例外に設定値が出ないこと（#382）。
public sealed class BridgeOptionsLoaderTests
{
    private static IConfiguration Config(params (string Key, string? Value)[] items)
        => new ConfigurationBuilder().AddInMemoryCollection(items.ToDictionary(i => i.Key, i => i.Value)).Build();

    private static string AllText(Exception ex)
    {
        var text = new System.Text.StringBuilder();
        for (var e = ex; e is not null; e = e.InnerException!)
        {
            text.AppendLine(e.Message);
        }

        text.AppendLine(ex.ToString());
        return text.ToString();
    }

    [Theory]
    [InlineData("Enabled", "s3cret-looking-value")]
    [InlineData("TenantId", "s3cret-looking-value")]
    [InlineData("AllowDevelopmentHttp", "s3cret-looking-value")]
    [InlineData("PasswordLogin:MaxAttemptsPerIp", "s3cret-looking-value")]
    public void 型違いでは項目名だけを示し設定値を含めない(string key, string value)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => BridgeOptionsLoader.Load(Config((key, value))));
        Assert.DoesNotContain(value, AllText(ex));
        Assert.Null(ex.InnerException);
    }

    [Fact]
    public void 型違いの項目名はメッセージに含める()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => BridgeOptionsLoader.Load(Config(("TenantId", "abc"))));
        Assert.Contains("TenantId", ex.Message);
    }

    [Fact]
    public void 値が項目名に似た形を含んでも値を出さない()
    {
        const string value = "x' at 'LEAK' to type 'y";
        var ex = Assert.Throws<InvalidOperationException>(() => BridgeOptionsLoader.Load(Config(("TenantId", value))));
        Assert.DoesNotContain("LEAK", AllText(ex));
        Assert.Contains("TenantId", ex.Message);
    }

    [Fact]
    public void 正しい設定と空の設定は従来どおり読める()
    {
        Assert.False(BridgeOptionsLoader.Load(Config()).Enabled);
        var bridge = BridgeOptionsLoader.Load(Config(("Enabled", "true"), ("TenantId", "7")));
        Assert.True(bridge.Enabled);
        Assert.Equal(7, bridge.TenantId);
    }
}
