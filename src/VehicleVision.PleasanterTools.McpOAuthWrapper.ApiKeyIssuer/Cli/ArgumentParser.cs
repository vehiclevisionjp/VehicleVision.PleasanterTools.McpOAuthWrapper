namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Cli;

/// <summary>使い方の誤り（終了コード 2）。メッセージには入力の値を含めない（秘密が混ざりうるため、名前だけを示す）。</summary>
internal sealed class UsageException(string message) : Exception(message);

internal sealed record OptionSpec(string Name, bool TakesValue, string ValueName, string Description, string? Env = null, char? Short = null);

internal sealed record CommandSpec(string Name, string Summary, IReadOnlyList<OptionSpec> Options, string? PositionalName = null);

internal sealed class ParsedArguments
{
    public string? Command { get; set; }
    public bool Help { get; set; }
    public bool Version { get; set; }
    public bool Json { get; set; }
    public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Flags { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> Positionals { get; } = [];

    public bool Has(string name) => Flags.Contains(name) || Values.ContainsKey(name);
}

/// <summary>
/// 引数の解析。--名前・-名前・/名前 の 3 書式、名前 値・名前=値・名前:値 の 3 通り、大文字小文字を区別しない。
/// 既知の名前のときだけオプションとして扱い、-- で始まる未知の名前はエラー。値を取るオプションの次のトークンは常に値として取る。
/// </summary>
internal static class ArgumentParser
{
    private static readonly OptionSpec[] GlobalOptions =
    [
        new("help", false, "", "Show this help.", Short: 'h'),
        new("version", false, "", "Show the version."),
        new("json", false, "", "Write the result as one JSON object to stdout.")
    ];

    public static ParsedArguments Parse(IReadOnlyList<string> args, IReadOnlyList<CommandSpec> commands)
    {
        var parsed = new ParsedArguments();
        CommandSpec? command = null;
        var onlyPositionals = false;
        for (var i = 0; i < args.Count; i++)
        {
            var token = args[i];
            if (onlyPositionals)
            {
                AddPositional(parsed, command, token);
                continue;
            }

            if (token == "--")
            {
                onlyPositionals = true;
                continue;
            }

            if (token is "-?" or "/?")
            {
                parsed.Help = true;
                continue;
            }

            var shape = Shape(token);
            if (shape is null)
            {
                if (command is null)
                {
                    if (parsed.Command is null && token.Equals("help", StringComparison.OrdinalIgnoreCase))
                    {
                        parsed.Help = true;
                        parsed.Command = null;
                        command = null;
                        continue;
                    }

                    command = commands.FirstOrDefault(c => c.Name.Equals(token, StringComparison.OrdinalIgnoreCase))
                        ?? throw new UsageException("Unknown command: " + CliOutput.Ascii(token));
                    parsed.Command = command.Name;
                }
                else
                {
                    AddPositional(parsed, command, token);
                }

                continue;
            }

            var (dashes, name, inline) = shape.Value;
            var spec = Find(name, dashes, command);
            if (spec is null)
            {
                if (dashes == 2)
                {
                    throw new UsageException("Unknown option: --" + CliOutput.Ascii(name));
                }

                if (command?.PositionalName is not null)
                {
                    AddPositional(parsed, command, token);
                    continue;
                }

                if (command is null)
                {
                    throw new UsageException("Unknown command: " + CliOutput.Ascii(token));
                }

                throw new UsageException("Unknown option or argument: " + CliOutput.Ascii(token.Split('=', ':')[0]));
            }

            var display = "--" + spec.Name;
            if (spec.Name is "help" or "version" or "json")
            {
                if (inline is not null)
                {
                    throw new UsageException($"Option {display} does not take a value.");
                }

                switch (spec.Name)
                {
                    case "help":
                        parsed.Help = true;
                        break;
                    case "version":
                        parsed.Version = true;
                        break;
                    default:
                        parsed.Json = true;
                        break;
                }

                continue;
            }

            if (parsed.Has(spec.Name))
            {
                throw new UsageException($"Option {display} was specified more than once.");
            }

            if (!spec.TakesValue)
            {
                if (inline is not null)
                {
                    throw new UsageException($"Option {display} does not take a value.");
                }

                parsed.Flags.Add(spec.Name);
                continue;
            }

            string? value = inline;
            if (value is null)
            {
                if (i + 1 >= args.Count || IsKnownLongOption(args[i + 1], command))
                {
                    throw new UsageException($"Option {display} requires a value.");
                }

                value = args[++i];
            }

            parsed.Values[spec.Name] = value;
        }

        return parsed;
    }

    public static int ParseInt(string optionName, string value, int min, int max)
    {
        if (!int.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var number)
            || number < min || number > max)
        {
            throw new UsageException($"Option --{optionName} must be an integer from {min} to {max}.");
        }

        return number;
    }

    private static void AddPositional(ParsedArguments parsed, CommandSpec? command, string token)
    {
        if (command?.PositionalName is null)
        {
            throw new UsageException("Unknown option or argument: " + CliOutput.Ascii(token.Split('=', ':')[0]));
        }

        if (parsed.Positionals.Count >= 1)
        {
            throw new UsageException("Too many arguments. At most 1 positional argument(s) allowed.");
        }

        parsed.Positionals.Add(token);
    }

    private static bool IsKnownLongOption(string token, CommandSpec? command)
    {
        var shape = Shape(token);
        return shape is { dashes: 2 } s && Find(s.name, 2, command) is not null;
    }

    private static OptionSpec? Find(string name, int dashes, CommandSpec? command)
    {
        foreach (var spec in GlobalOptions.Concat(command?.Options ?? []))
        {
            if (spec.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return spec;
            }

            if (dashes == 1 && spec.Short is { } s && name.Length == 1 && char.ToLowerInvariant(name[0]) == s)
            {
                return spec;
            }
        }

        return null;
    }

    /// <summary>トークンの形。-- / - / / で始まり名前を持つならその分解、そうでなければ null。</summary>
    private static (int dashes, string name, string? inline)? Shape(string token)
    {
        int dashes;
        if (token.StartsWith("--", StringComparison.Ordinal))
        {
            dashes = 2;
        }
        else if (token.Length >= 2 && (token[0] == '-' || token[0] == '/'))
        {
            dashes = 1;
        }
        else
        {
            return null;
        }

        var body = token[dashes..];
        var separator = body.IndexOfAny(['=', ':']);
        var name = separator < 0 ? body : body[..separator];
        string? inline = separator < 0 ? null : body[(separator + 1)..];
        if (name.Length == 0)
        {
            return dashes == 2 ? (dashes, name, inline) : null;
        }

        return (dashes, name, inline);
    }
}
