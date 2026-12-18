using System.Reflection;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Data;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Cli;

/// <summary>実行環境（テストで差し替える）。</summary>
internal sealed class CliEnvironment
{
    public required TextWriter Stdout { get; init; }
    public required TextWriter Stderr { get; init; }
    public required TextReader Stdin { get; init; }
    public required Func<string, string?> GetVariable { get; init; }
    public bool StdoutIsTerminal { get; init; }
    public bool StderrIsTerminal { get; init; }
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    public string OperatorName { get; init; } = Environment.UserName;
    public Func<Dbms, string, IUserDirectory> CreateDirectory { get; init; } = (dbms, text) => new AdoUserDirectory(dbms, text);
    public Func<Dbms, string, IApiKeyStore> CreateStore { get; init; } = (dbms, text) => new AdoApiKeyStore(dbms, text);
}

/// <summary>終了コード（DesignReference の CLI の共通定義）。</summary>
internal static class ExitCode
{
    public const int Success = 0;
    public const int Failure = 1;
    public const int Usage = 2;
    public const int Interrupted = 130;
}

internal sealed class CliApp(CliEnvironment env)
{
    public const string ToolName = "apikey-issuer";
    public const string EnvDbms = "APIKEY_ISSUER_DBMS";
    public const string EnvConfig = "APIKEY_ISSUER_CONFIG";
    public const string EnvReadConnection = "APIKEY_ISSUER_READ_CONNECTION_STRING";
    public const string EnvWriteConnection = "APIKEY_ISSUER_WRITE_CONNECTION_STRING";
    public const string EnvHmacSecret = "APIKEY_ISSUER_HMAC_SECRET_HEX";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        // ASCII の表示可能な文字以外は \uXXXX にする。
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.BasicLatin)
    };

    internal static readonly IReadOnlyList<CommandSpec> Commands =
    [
        new("issue", "Issue API keys to eligible users whose key is empty. Dry run unless --execute is given.",
        [
            new("dbms", true, "NAME", "Database: " + DbmsNames.List + ". [env " + EnvDbms + "]", EnvDbms),
            new("config", true, "FILE", "Config file (TenantId, DatabaseTimeZoneId, AccessRules, ConnectionAccess). [env " + EnvConfig + "]", EnvConfig),
            new("tenant-id", true, "N", "Tenant to process. Overrides TenantId in the config file."),
            new("execute", false, "", "Write the keys. Without it, only list the targets (dry run)."),
            new("expect-count", true, "N", "With --execute: the target count seen in the dry run. Nothing is written if it differs."),
            new("audit-log", true, "FILE", "Audit log file (appended hash chain). Required with --execute. Needs " + EnvHmacSecret + "."),
            new("read-connection-stdin", false, "", "Read the read-only connection string from the first line of stdin. [env " + EnvReadConnection + "]"),
            new("write-connection-stdin", false, "", "Read the write connection string from the first line of stdin. [env " + EnvWriteConnection + "]")
        ]),
        new("completion", "Print a shell completion script (powershell | bash | zsh) to stdout.", [], "SHELL")
    ];

    public async Task<int> RunAsync(IReadOnlyList<string> args, CancellationToken cancellationToken)
    {
        var color = env.GetVariable("NO_COLOR") is null or "";
        var output = new CliOutput(env.Stdout, env.Stderr, env.StdoutIsTerminal && color, env.StderrIsTerminal && color);
        ParsedArguments? parsed = null;
        var json = args.Any(a => a.TrimStart('-', '/').Equals("json", StringComparison.OrdinalIgnoreCase) && a.Length > 1 && a != "--");
        var command = Commands.FirstOrDefault(c => args.Count > 0 && c.Name.Equals(args[0], StringComparison.OrdinalIgnoreCase))?.Name ?? ToolName;
        try
        {
            parsed = ArgumentParser.Parse(args, Commands);
            if (parsed.Help)
            {
                output.Raw(HelpText(parsed.Command));
                return ExitCode.Success;
            }

            if (parsed.Version)
            {
                var version = Version();
                if (parsed.Json)
                {
                    output.Raw(Serialize(new Dictionary<string, object?> { ["command"] = "version", ["ok"] = true, ["version"] = version }));
                }
                else
                {
                    output.Raw($"{ToolName} {version}\n");
                }

                return ExitCode.Success;
            }

            if (parsed.Command is null)
            {
                throw new UsageException("No command was given.");
            }

            if (parsed.Command == "completion")
            {
                if (parsed.Positionals.Count == 0)
                {
                    throw new UsageException("Specify a shell: powershell, bash or zsh.");
                }

                output.Raw(CompletionScripts.Generate(parsed.Positionals[0], ToolName, Commands, DbmsNames.List));
                return ExitCode.Success;
            }

            return await IssueAsync(parsed, output, cancellationToken);
        }
        catch (UsageException e)
        {
            return Fail(output, (parsed?.Json ?? json), parsed?.Command ?? command, ExitCode.Usage, "Usage", e.Message, usage: true);
        }
        catch (ConfigException e)
        {
            return Fail(output, (parsed?.Json ?? json), parsed?.Command ?? command, ExitCode.Usage, "ConfigInvalid", e.Message, usage: true);
        }
        catch (EvidenceWriteException e)
        {
            return Fail(output, (parsed?.Json ?? json), parsed?.Command ?? command, ExitCode.Failure, "AuditFailed", e.Message);
        }
        catch (OperationCanceledException)
        {
            return Fail(output, (parsed?.Json ?? json), parsed?.Command ?? command, ExitCode.Interrupted, "Interrupted", "Interrupted.");
        }
        catch (Exception e)
        {
            // 例外の文言は出さない（接続文字列などの秘密が混ざりうる）。型名だけにする。
            return Fail(output, (parsed?.Json ?? json) && !output.HasWrittenToStdout, parsed?.Command ?? command, ExitCode.Failure,
                "UnexpectedError", $"Unexpected error ({e.GetType().Name}).");
        }
    }

    private async Task<int> IssueAsync(ParsedArguments parsed, CliOutput output, CancellationToken cancellationToken)
    {
        var execute = parsed.Flags.Contains("execute");
        var dbmsText = parsed.Values.GetValueOrDefault("dbms") ?? env.GetVariable(EnvDbms);
        if (!DbmsNames.TryParse(dbmsText, out var dbms))
        {
            throw new UsageException("Option --dbms is required. Use " + DbmsNames.List + ".");
        }

        var configPath = parsed.Values.GetValueOrDefault("config") ?? env.GetVariable(EnvConfig);
        if (string.IsNullOrEmpty(configPath))
        {
            throw new UsageException("Option --config is required.");
        }

        var config = IssuerConfig.Load(configPath);
        int tenantId;
        if (parsed.Values.TryGetValue("tenant-id", out var tenantText))
        {
            tenantId = ArgumentParser.ParseInt("tenant-id", tenantText, 1, int.MaxValue);
        }
        else
        {
            tenantId = config.TenantId is > 0 ? config.TenantId.Value : throw new UsageException("Option --tenant-id is required (or set TenantId in the config file).");
        }

        int? expectCount = null;
        if (parsed.Values.TryGetValue("expect-count", out var expectText))
        {
            expectCount = ArgumentParser.ParseInt("expect-count", expectText, 0, int.MaxValue);
        }

        if (execute)
        {
            if (expectCount is null)
            {
                throw new UsageException("Option --expect-count is required with --execute.");
            }

            if (!parsed.Values.ContainsKey("audit-log"))
            {
                throw new UsageException("Option --audit-log is required with --execute.");
            }
        }
        else if (expectCount is not null)
        {
            throw new UsageException("Option --expect-count can be used only with --execute.");
        }

        if (parsed.Flags.Contains("read-connection-stdin") && parsed.Flags.Contains("write-connection-stdin"))
        {
            throw new UsageException("Use only one of --read-connection-stdin and --write-connection-stdin.");
        }

        var readConnection = parsed.Flags.Contains("read-connection-stdin")
            ? ReadStdinLine("--read-connection-stdin")
            : NullIfEmpty(env.GetVariable(EnvReadConnection));
        var writeConnection = parsed.Flags.Contains("write-connection-stdin")
            ? ReadStdinLine("--write-connection-stdin")
            : NullIfEmpty(env.GetVariable(EnvWriteConnection));
        if (execute && writeConnection is null)
        {
            throw new UsageException($"The write connection string is required with --execute. Set {EnvWriteConnection} or use --write-connection-stdin.");
        }

        if (readConnection is null)
        {
            if (writeConnection is null)
            {
                throw new UsageException($"The read connection string is required. Set {EnvReadConnection} or use --read-connection-stdin.");
            }

            output.Warn("No read-only connection string is set. The write connection is also used for reading.");
        }

        var readString = readConnection ?? writeConnection!;
        parsed.Values.TryGetValue("audit-log", out var auditPath);
        var mode = execute ? "execute" : "dry-run";
        var timeZone = TimeZoneInfo.FindSystemTimeZoneById(config.DatabaseTimeZoneId);
        var operatorName = CliOutput.Ascii(env.OperatorName);

        // 証左（ラッパーのログイン中の自動発行と同じ連鎖の形、#388）には HMAC の秘密が必須。キーはフィンガープリントだけを残す。
        byte[]? fingerprintSecret = null;
        if (auditPath is not null)
        {
            fingerprintSecret = KeyFingerprint.ParseSecret(NullIfEmpty(env.GetVariable(EnvHmacSecret)))
                ?? throw new UsageException($"{EnvHmacSecret} ({KeyFingerprint.MinimumSecretBytes * 2} or more hexadecimal characters) is required with --audit-log.");
        }

        var runId = Guid.NewGuid().ToString("N");
        var target = ConnectionFactory.Target(dbms, writeConnection ?? readString);
        var store = execute ? env.CreateStore(dbms, writeConnection!) : null;
        var core = auditPath is null
            ? null
            : new ApiKeyIssueCore(store ?? new NoWriteStore(), new EvidenceLog(auditPath, fingerprintSecret!), fingerprintSecret!, target,
                $"{ToolName}/{Version()}", env.Clock);

        // 実行単位の行（開始・予行・中止・終了・読み取りの失敗）も、1 件ごとの行と同じ連鎖へ書く。書けなければ EvidenceWriteException で止める。
        async Task RunRowAsync(string name, params (string Name, object? Value)[] extra)
        {
            if (core is null)
            {
                return;
            }

            var row = core.CommonFields(runId, "run", execute ? "issue" : "dry_run", IssueRunner.Route, operatorName, null);
            row.Add(new("event", name));
            row.Add(new("tenantId", tenantId));
            row.AddRange(extra.Select(e => new KeyValuePair<string, object?>(e.Name, e.Value)));
            await core.Evidence.AppendAsync(row, CancellationToken.None);
        }

        IReadOnlyList<UserRow> users;
        TenantRow? tenant;
        GroupDirectory groups = GroupDirectory.None;
        try
        {
            var directory = env.CreateDirectory(dbms, readString);
            users = await directory.ReadUsersAsync(tenantId, cancellationToken);
            tenant = await directory.ReadTenantAsync(tenantId, cancellationToken);
            if (config.ConnectionAccess.UsesGroups)
            {
                groups = await directory.ReadGroupsAsync(tenantId, cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception e)
        {
            await RunRowAsync("failed-to-read", ("errorType", e.GetType().Name));
            return Fail(output, parsed.Json, "issue", ExitCode.Failure, "DatabaseError", $"Reading the database failed ({e.GetType().Name}).");
        }

        var plan = IssuePlanner.Plan(tenantId, users, tenant, groups, config.ConnectionAccess, env.Clock.GetUtcNow().UtcDateTime, timeZone);
        var dbmsName = DbmsNames.Display(dbms);
        await RunRowAsync(execute ? "run-start" : "dry-run", ("dbms", dbmsName), ("targetCount", plan.TargetUserIds.Count),
            ("expectCount", expectCount), ("targetUserIds", plan.TargetUserIds));

        var errors = new List<(string Code, string Message)>();
        var fields = new Dictionary<string, object?>
        {
            ["mode"] = mode,
            ["dbms"] = dbmsName,
            ["tenantId"] = tenantId,
            ["operator"] = operatorName,
            ["totalUsers"] = plan.TotalUsers,
            ["excluded"] = Enum.GetValues<ExclusionReason>().ToDictionary(r => ExclusionName(r), r => plan.Excluded.GetValueOrDefault(r)),
            ["targetCount"] = plan.TargetUserIds.Count,
            ["targetUserIds"] = plan.TargetUserIds
        };

        if (!execute)
        {
            if (!parsed.Json)
            {
                output.Info("Dry run. No key is created and nothing is written to the database.");
                PrintPlan(output, plan, dbmsName);
                output.Ok($"Dry run finished. To issue keys, run again with --execute --expect-count {plan.TargetUserIds.Count} --audit-log <file>.");
            }
            else
            {
                output.Raw(Serialize(Frame("issue", ExitCode.Success, errors, fields)));
            }

            return ExitCode.Success;
        }

        if (plan.TargetUserIds.Count != expectCount)
        {
            await RunRowAsync("aborted", ("reason", "count-mismatch"), ("targetCount", plan.TargetUserIds.Count), ("expectCount", expectCount));
            return Fail(output, parsed.Json, "issue", ExitCode.Failure, "CountMismatch",
                $"The target count is {plan.TargetUserIds.Count}, not {expectCount}. Nothing was written. Run the dry run again and check the targets.");
        }

        var result = await IssueRunner.RunAsync(plan, core!, runId, operatorName, cancellationToken);
        try
        {
            await RunRowAsync("run-end", ("issuedCount", result.Issued.Count), ("skippedCount", result.Skipped.Count),
                ("failedCount", result.Failed.Count), ("notProcessed", result.NotProcessed), ("interrupted", result.Interrupted),
                ("issuedUserIds", result.Issued), ("skippedUserIds", result.Skipped), ("failedUserIds", result.Failed));
        }
        catch (EvidenceWriteException) when (result.EvidenceStopped)
        {
            // 証左が書けないことは、下の AuditFailed で伝える。
        }

        fields["issued"] = result.Issued;
        fields["skipped"] = result.Skipped;
        fields["failed"] = result.Failed;
        fields["notProcessed"] = result.NotProcessed;
        fields["auditLog"] = true;
        fields["runId"] = runId;
        var exit = ExitCode.Success;
        if (result.EvidenceStopped)
        {
            exit = ExitCode.Failure;
            errors.Add(("AuditFailed", $"The evidence log cannot be appended. Stopped. {result.NotProcessed} target(s) were not processed."));
        }
        else if (result.Interrupted)
        {
            exit = ExitCode.Interrupted;
            errors.Add(("Interrupted", $"Interrupted. {result.NotProcessed} target(s) were not processed."));
        }
        else if (result.Failed.Count > 0)
        {
            exit = ExitCode.Failure;
            errors.Add(("IssueFailed", $"{result.Failed.Count} user(s) failed."));
        }

        if (parsed.Json)
        {
            output.Raw(Serialize(Frame("issue", exit, errors, fields)));
            foreach (var (_, message) in errors)
            {
                output.Error(message);
            }

            return exit;
        }

        output.Info($"Executed by {operatorName}. Route: {IssueRunner.Route}. Run: {runId}.");
        PrintPlan(output, plan, dbmsName);
        PrintIds(output, "Issued", result.Issued);
        PrintIds(output, "Skipped (already has a key)", result.Skipped);
        PrintIds(output, "Failed", result.Failed);
        foreach (var (_, message) in errors)
        {
            output.Error(message);
        }

        if (exit == ExitCode.Success)
        {
            output.Ok($"Issued {result.Issued.Count} key(s). Skipped {result.Skipped.Count}. Failed 0.");
        }

        return exit;
    }

    private string ReadStdinLine(string option)
    {
        var line = env.Stdin.ReadLine();
        return string.IsNullOrWhiteSpace(line) ? throw new UsageException($"Option {option} needs a connection string on the first line of stdin.") : line.Trim();
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static void PrintPlan(CliOutput output, IssuePlan plan, string dbmsName)
    {
        output.Line($"Tenant: {plan.TenantId} ({dbmsName})");
        output.Line($"Users in tenant: {plan.TotalUsers}");
        output.Line("Excluded:");
        foreach (var reason in Enum.GetValues<ExclusionReason>())
        {
            output.Line($"  {ExclusionName(reason)}: {plan.Excluded.GetValueOrDefault(reason)}");
        }

        PrintIds(output, "Targets", plan.TargetUserIds);
    }

    private static void PrintIds(CliOutput output, string title, IReadOnlyList<int> ids)
    {
        output.Line($"{title}: {ids.Count}");
        foreach (var id in ids)
        {
            output.Line($"  user {id}");
        }
    }

    private static string ExclusionName(ExclusionReason reason) => reason switch
    {
        ExclusionReason.HasApiKey => "hasApiKey",
        ExclusionReason.Disabled => "disabled",
        ExclusionReason.Lockout => "lockout",
        ExclusionReason.LoginExpired => "loginExpired",
        ExclusionReason.ApiDisabled => "apiDisabled",
        ExclusionReason.RuleDenied => "ruleDenied",
        ExclusionReason.TenantNotFound => "tenantNotFound",
        ExclusionReason.ContractExpired => "contractExpired",
        ExclusionReason.ContractApiDisabled => "contractApiDisabled",
        _ => "groupLimitExceeded"
    };

    private int Fail(CliOutput output, bool json, string command, int exitCode, string code, string message, bool usage = false)
    {
        output.Error(message);
        if (usage)
        {
            output.ErrLine($"Run '{ToolName} --help' for usage.");
        }

        if (json)
        {
            output.Raw(Serialize(Frame(command, exitCode, [(code, message)], null)));
        }

        return exitCode;
    }

    private static Dictionary<string, object?> Frame(string command, int exitCode, List<(string Code, string Message)> errors,
        Dictionary<string, object?>? fields)
    {
        var frame = new Dictionary<string, object?>
        {
            ["command"] = command,
            ["ok"] = exitCode == 0,
            ["exitCode"] = exitCode,
            ["errors"] = errors.Select(e => new Dictionary<string, object?> { ["code"] = e.Code, ["message"] = CliOutput.Ascii(e.Message) }).ToList(),
            ["warnings"] = Array.Empty<object>()
        };
        if (fields is not null)
        {
            foreach (var field in fields)
            {
                frame[field.Key] = field.Value;
            }
        }

        return frame;
    }

    private static string Serialize(Dictionary<string, object?> value) => JsonSerializer.Serialize(value, JsonOptions) + "\n";

    private static string Version()
    {
        var text = typeof(CliApp).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        var plus = text.IndexOf('+');
        return plus >= 0 ? text[..plus] : text;
    }

    internal static string HelpText(string? command)
    {
        var builder = new System.Text.StringBuilder();
        var spec = Commands.FirstOrDefault(c => c.Name == command);
        builder.Append($"{ToolName} - issue API keys to Pleasanter users in bulk (administrator tool, separate from the wrapper service).\n\n");
        builder.Append("Usage:\n");
        builder.Append($"  {ToolName} issue --dbms <NAME> --config <FILE> [--tenant-id <N>] [--execute --expect-count <N> --audit-log <FILE>] [options]\n");
        builder.Append($"  {ToolName} completion <powershell|bash|zsh>\n");
        builder.Append($"  {ToolName} --help | --version\n\n");
        builder.Append("Commands:\n");
        foreach (var c in Commands)
        {
            builder.Append($"  {c.Name,-12}{c.Summary}\n");
        }

        foreach (var c in spec is null ? Commands.Where(c => c.Options.Count > 0) : [spec])
        {
            if (c.Options.Count == 0)
            {
                continue;
            }

            builder.Append($"\nOptions for '{c.Name}':\n");
            foreach (var o in c.Options)
            {
                var left = "--" + o.Name + (o.TakesValue ? " <" + o.ValueName + ">" : "");
                builder.Append($"  {left,-32}{o.Description}\n");
            }
        }

        builder.Append("\nCommon options:\n");
        builder.Append($"  {"-h, --help, -?, /?",-32}Show this help.\n");
        builder.Append($"  {"--version",-32}Show the version.\n");
        builder.Append($"  {"--json",-32}Write the result as one JSON object to stdout.\n");
        builder.Append("\nOptions can also be written as -name or /name, and as name=value or name:value.\n");
        builder.Append("\nCredentials are never accepted on the command line. Use the environment variables or stdin.\n");
        builder.Append($"Set {EnvHmacSecret} ({KeyFingerprint.MinimumSecretBytes * 2} or more hex characters) when --audit-log is given. The audit log is a hash chain\n");
        builder.Append("(seq, prev, mac) shared with the wrapper's sign-in auto-issue. It keeps only an HMAC fingerprint of each issued key.\n");
        builder.Append("\nExit codes:\n  0 success, 1 failure, 2 usage error, 130 interrupted.\n");
        return builder.ToString();
    }
}

// 予行で証左だけを書くときの中核のストア。予行は DB へ書かないため、呼ばれたら誤り。
internal sealed class NoWriteStore : IApiKeyStore
{
    public Task<KeyState> ProbeAsync(int tenantId, int userId, CancellationToken cancellationToken) => throw new InvalidOperationException("Dry run.");

    public Task<bool> KeyExistsAsync(string apiKey, CancellationToken cancellationToken) => throw new InvalidOperationException("Dry run.");

    public Task<int> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken) => throw new InvalidOperationException("Dry run.");
}
