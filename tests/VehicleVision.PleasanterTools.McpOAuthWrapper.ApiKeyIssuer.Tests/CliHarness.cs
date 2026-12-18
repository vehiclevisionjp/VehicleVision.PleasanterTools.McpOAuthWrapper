using System.Text.RegularExpressions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Cli;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Tests;

internal sealed class FixedClock(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

internal sealed class FakeDirectory(IReadOnlyList<UserRow> users, GroupDirectory? groups = null) : IUserDirectory
{
    public int GroupReads { get; private set; }

    public TenantRow? Tenant { get; set; } = new(false, null, null);

    public Task<TenantRow?> ReadTenantAsync(int tenantId, CancellationToken cancellationToken) => Task.FromResult(Tenant);

    public Task<IReadOnlyList<UserRow>> ReadUsersAsync(int tenantId, CancellationToken cancellationToken)
        => Task.FromResult<IReadOnlyList<UserRow>>(users.Where(u => u.TenantId == tenantId).ToList());

    public Task<GroupDirectory> ReadGroupsAsync(int tenantId, CancellationToken cancellationToken)
    {
        GroupReads++;
        return Task.FromResult(groups ?? GroupDirectory.None);
    }
}

/// <summary>書き込みの記録。ApiKey が空の利用者だけを更新する（本物の条件付き UPDATE と同じ）。</summary>
internal sealed class FakeStore(IEnumerable<int> alreadyHaveKey, IEnumerable<int>? failing = null) : IApiKeyStore
{
    private readonly HashSet<int> hasKey = [.. alreadyHaveKey];
    private readonly HashSet<int> failing = [.. failing ?? []];
    public List<(int UserId, string Key)> Written { get; } = [];
    public int Calls { get; private set; }

    public Task<KeyState> ProbeAsync(int tenantId, int userId, CancellationToken cancellationToken)
        => Task.FromResult(hasKey.Contains(userId) ? KeyState.Present : KeyState.Empty);

    public Task<bool> KeyExistsAsync(string apiKey, CancellationToken cancellationToken)
        => Task.FromResult(Written.Any(w => w.Key == apiKey));

    public Task<int> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken)
    {
        Calls++;
        if (failing.Contains(userId))
        {
            throw new InvalidOperationException("Server=secret-host;Password=SECRET-MESSAGE-" + apiKey);
        }

        if (!hasKey.Add(userId))
        {
            return Task.FromResult(0);
        }

        Written.Add((userId, apiKey));
        return Task.FromResult(1);
    }
}

internal sealed class CliHarness : IDisposable
{
    public static readonly DateTime Now = new(2026, 11, 30, 12, 0, 0);

    public const string HmacSecretHex = "00112233445566778899aabbccddeeff";

    public static byte[] HmacSecret => Convert.FromHexString(HmacSecretHex);

    public StringWriter Stdout { get; } = new();
    public StringWriter Stderr { get; } = new();
    public Dictionary<string, string> Variables { get; } = new()
    {
        ["APIKEY_ISSUER_READ_CONNECTION_STRING"] = "Server=read-secret-host;Password=READ-SECRET",
        ["APIKEY_ISSUER_HMAC_SECRET_HEX"] = HmacSecretHex
    };
    public string Stdin { get; set; } = "";
    public bool StdoutIsTerminal { get; set; }
    public FakeDirectory Directory { get; set; }
    public FakeStore Store { get; set; }
    public string WorkDir { get; } = System.IO.Directory.CreateTempSubdirectory("apikey-issuer-test-").FullName;
    public string ConfigPath => Path.Combine(WorkDir, "config.json");
    public string AuditPath => Path.Combine(WorkDir, "audit.log");

    public CliHarness(IReadOnlyList<UserRow> users, string? configJson = null, IEnumerable<int>? alreadyHaveKey = null,
        IEnumerable<int>? failing = null, GroupDirectory? groups = null)
    {
        Directory = new FakeDirectory(users, groups);
        Store = new FakeStore(alreadyHaveKey ?? [], failing);
        File.WriteAllText(ConfigPath, configJson ?? "{ \"TenantId\": 1 }");
    }

    public static UserRow User(int id, int tenant = 1, int dept = 0, bool hasKey = false, bool disabled = false,
        bool lockout = false, DateTime? expiry = null, int period = 0, DateTime? last = null, string? settings = null,
        bool allowApi = false, string? timeZone = null)
        => new(tenant, id, dept, hasKey, disabled, lockout, expiry, period, last, settings, allowApi, timeZone);

    public async Task<int> RunAsync(string[] args, CancellationToken cancellationToken = default)
    {
        var app = new CliApp(new CliEnvironment
        {
            Stdout = Stdout,
            Stderr = Stderr,
            Stdin = new StringReader(Stdin),
            GetVariable = name => Variables.GetValueOrDefault(name),
            StdoutIsTerminal = StdoutIsTerminal,
            Clock = new FixedClock(new DateTimeOffset(DateTime.SpecifyKind(Now, DateTimeKind.Utc))),
            OperatorName = "tester",
            CreateDirectory = (_, _) => Directory,
            CreateStore = (_, _) => Store
        });
        return await app.RunAsync(args, cancellationToken);
    }

    public string[] Issue(params string[] extra)
        => ["issue", "--dbms", "PostgreSQL", "--config", ConfigPath, .. extra];

    public string AuditText => File.Exists(AuditPath) ? File.ReadAllText(AuditPath) : "";

    public static bool IsAscii(string text) => text.All(c => c is '\n' or '\r' or (>= ' ' and <= '~') || c == '\u001b');

    public static readonly Regex KeyPattern = new("^[0-9a-f]{128}$");

    public void Dispose()
    {
        try
        {
            System.IO.Directory.Delete(WorkDir, true);
        }
        catch (IOException)
        {
        }
    }
}
