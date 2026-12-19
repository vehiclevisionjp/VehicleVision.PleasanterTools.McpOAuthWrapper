using System.Text.Json;
using StackExchange.Redis;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 流量制限の設定の読み込みで、保存先（ファイル・KVS）が使えないときの例外を、ホストを止めずに握りつぶせること（#381）。
public sealed class McpRateLimitSettingsStorageErrorTests
{
    [Fact]
    public void KVSのタイムアウトは保存先の障害として扱う()
    {
        // RedisTimeoutException は RedisException ではなく TimeoutException の派生。以前はこれが漏れて、ホストが止まった。
        var error = new RedisTimeoutException(CommandFlags.None, "The message timed out in the backlog", CommandStatus.WaitingInBacklog);
        Assert.IsNotAssignableFrom<RedisException>(error);
        Assert.True(McpRateLimitSettings.IsStorageError(error));
    }

    [Theory]
    [MemberData(nameof(StorageErrors))]
    public void 従来の保存先の障害も引き続き対象にする(Exception error) =>
        Assert.True(McpRateLimitSettings.IsStorageError(error));

    [Fact]
    public void 取り消しと想定外の例外は対象にしない()
    {
        Assert.False(McpRateLimitSettings.IsStorageError(new OperationCanceledException()));
        Assert.False(McpRateLimitSettings.IsStorageError(new InvalidOperationException()));
        Assert.False(McpRateLimitSettings.IsStorageError(new ArgumentException("x")));
    }

    public static TheoryData<Exception> StorageErrors() => new()
    {
        new IOException(),
        new UnauthorizedAccessException(),
        new JsonException(),
        new InvalidDataException(),
        new TimeoutException(),
        new RedisConnectionException(ConnectionFailureType.UnableToConnect, CommandFlags.None, "x", null!, CommandStatus.Unknown),
    };
}
