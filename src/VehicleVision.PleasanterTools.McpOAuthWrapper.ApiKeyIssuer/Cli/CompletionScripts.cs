using System.Text;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Cli;

/// <summary>シェル補完のスクリプトの生成（PowerShell・bash・zsh）。コマンドとオプションの定義から作る。ASCII、LF。</summary>
internal static class CompletionScripts
{
    public static readonly string[] Shells = ["powershell", "bash", "zsh"];

    public static string Generate(string shell, string toolName, IReadOnlyList<CommandSpec> commands, string dbmsList)
    {
        var global = new[] { "--help", "--version", "--json" };
        var commandNames = commands.Select(c => c.Name).ToArray();
        var optionsByCommand = commands.ToDictionary(c => c.Name,
            c => c.Options.Select(o => "--" + o.Name).Concat(global).ToArray());
        var dbms = dbmsList.Split('|', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        var function = "_" + toolName.Replace('-', '_') + "_complete";
        var builder = new StringBuilder();
        switch (shell.ToLowerInvariant())
        {
            case "bash":
            case "zsh":
                if (shell.Equals("zsh", StringComparison.OrdinalIgnoreCase))
                {
                    builder.Append("autoload -U +X bashcompinit && bashcompinit\n");
                }

                builder.Append($"{function}() {{\n");
                builder.Append("  local cur=\"${COMP_WORDS[COMP_CWORD]}\" prev=\"${COMP_WORDS[COMP_CWORD-1]}\" cmd=\"${COMP_WORDS[1]}\"\n");
                builder.Append($"  if [ \"$prev\" = \"--dbms\" ]; then COMPREPLY=( $(compgen -W \"{string.Join(' ', dbms)}\" -- \"$cur\") ); return; fi\n");
                builder.Append("  case \"$cmd\" in\n");
                foreach (var command in commands)
                {
                    var words = command.PositionalName is null
                        ? string.Join(' ', optionsByCommand[command.Name])
                        : string.Join(' ', Shells);
                    builder.Append($"    {command.Name}) COMPREPLY=( $(compgen -W \"{words}\" -- \"$cur\") ) ;;\n");
                }

                builder.Append($"    *) COMPREPLY=( $(compgen -W \"{string.Join(' ', commandNames.Concat(global))}\" -- \"$cur\") ) ;;\n");
                builder.Append("  esac\n}\n");
                builder.Append($"complete -F {function} {toolName}\n");
                break;
            case "powershell":
                builder.Append($"Register-ArgumentCompleter -Native -CommandName '{toolName}' -ScriptBlock {{\n");
                builder.Append("  param($wordToComplete, $commandAst, $cursorPosition)\n");
                builder.Append("  $words = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })\n");
                builder.Append("  $command = if ($words.Count -gt 1) { $words[1] } else { '' }\n");
                builder.Append("  $previous = if ($words.Count -gt 1) { $words[$words.Count - 1] } else { '' }\n");
                builder.Append($"  if ($previous -eq '--dbms' -and $wordToComplete -eq '') {{ $candidates = @({Quote(dbms)}) }}\n");
                builder.Append($"  elseif ($words.Count -gt 2 -and $words[$words.Count - 2] -eq '--dbms') {{ $candidates = @({Quote(dbms)}) }}\n");
                foreach (var command in commands)
                {
                    var items = command.PositionalName is null ? optionsByCommand[command.Name] : Shells;
                    builder.Append($"  elseif ($command -eq '{command.Name}') {{ $candidates = @({Quote(items)}) }}\n");
                }

                builder.Append($"  else {{ $candidates = @({Quote(commandNames.Concat(global))}) }}\n");
                builder.Append("  $candidates | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n");
                builder.Append("    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n  }\n}\n");
                break;
            default:
                throw new UsageException("Unknown shell: " + CliOutput.Ascii(shell) + ". Use powershell, bash or zsh.");
        }

        return builder.ToString();
    }

    private static string Quote(IEnumerable<string> items) => string.Join(", ", items.Select(i => "'" + i + "'"));
}
