using System.Text.Json;
using StackExchange.Redis;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge.Kvs;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

internal sealed record McpRateLimitPolicy(McpRateLimitOptions Limits, TimeZoneInfo Zone)
{
    public McpRateLimitPolicy(McpRateLimitOptions limits)
        : this(limits, TimeZoneInfo.FindSystemTimeZoneById(limits.DayTimeZoneId)) { }
}

internal sealed class McpRateLimitSettings(BridgeOptions options, string directory, KvsBackend? kvs,
    ILogger<McpRateLimitSettings> logger) : BackgroundService
{
    private const string SettingsKey = "mcp-rate-limit-settings";
    private readonly string path = Path.Combine(directory, SettingsKey + ".json");
    private readonly SemaphoreSlim gate = new(1);
    private McpRateLimitPolicy current = new(options.McpRateLimit);
    private volatile bool storageUnavailable;

    public McpRateLimitPolicy Current => Volatile.Read(ref current);
    public bool StorageUnavailable => storageUnavailable;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await ReloadAsync(cancellationToken);
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await ReloadAsync(stoppingToken);
            }
            catch (Exception ex) when (IsStorageError(ex))
            {
                if (!storageUnavailable)
                {
                    logger.LogWarning("MCP レート制限設定を読み込めません。現在の設定を維持します（{Type}）。", ex.GetType().Name);
                }
                storageUnavailable = true;
            }
        }
    }

    public async Task<bool> SaveAsync(McpRateLimitOptions limits, CancellationToken cancellationToken)
    {
        var policy = new McpRateLimitPolicy(limits);
        await gate.WaitAsync(cancellationToken);
        try
        {
            var json = JsonSerializer.Serialize(limits);
            if (kvs is not null)
            {
                if (!await kvs.Database.StringSetAsync(kvs.Key(SettingsKey), json))
                {
                    return false;
                }
            }
            else
            {
                var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    await File.WriteAllTextAsync(temporary, json, cancellationToken);
                    File.Move(temporary, path, overwrite: true);
                }
                finally
                {
                    File.Delete(temporary);
                }
            }
            Volatile.Write(ref current, policy);
            storageUnavailable = false;
            return true;
        }
        catch (Exception ex) when (IsStorageError(ex))
        {
            storageUnavailable = true;
            logger.LogWarning("MCP レート制限設定を保存できません（{Type}）。", ex.GetType().Name);
            return false;
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task ReloadAsync(CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken);
        try
        {
            string? json;
            if (kvs is not null)
            {
                json = (string?)await kvs.Database.StringGetAsync(kvs.Key(SettingsKey)).WaitAsync(cancellationToken);
            }
            else
            {
                try
                {
                    json = await File.ReadAllTextAsync(path, cancellationToken);
                }
                catch (FileNotFoundException)
                {
                    json = null;
                }
            }

            var limits = json is null ? options.McpRateLimit : JsonSerializer.Deserialize<McpRateLimitOptions>(json);
            if (limits is null || limits.Validate().Count > 0)
            {
                throw new InvalidDataException("保存された MCP レート制限設定が不正です。");
            }
            Volatile.Write(ref current, new McpRateLimitPolicy(limits));
            storageUnavailable = false;
        }
        finally
        {
            gate.Release();
        }
    }

    private static bool IsStorageError(Exception error) =>
        error is IOException or UnauthorizedAccessException or JsonException or RedisException or InvalidDataException;
}
