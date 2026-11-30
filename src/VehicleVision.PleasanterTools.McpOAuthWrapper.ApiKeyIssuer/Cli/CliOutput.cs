using System.Text;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Cli;

/// <summary>
/// 出力（DesignReference の CLI の共通定義）。ASCII だけ、結果は stdout、診断は stderr、状態の行は接頭辞で始める。
/// 色は、出力先が端末で NO_COLOR が未設定のときだけ、接頭辞の部分に標準の 16 色の前景で付ける。
/// </summary>
internal sealed class CliOutput(TextWriter stdout, TextWriter stderr, bool stdoutColor, bool stderrColor)
{
    private const string Reset = "\u001b[0m";

    public bool HasWrittenToStdout { get; private set; }

    public void Info(string message) => WriteStatus(stdout, stdoutColor, "[INFO]", null, message, true);

    public void Ok(string message) => WriteStatus(stdout, stdoutColor, "[OK]", "32", message, true);

    public void Warn(string message) => WriteStatus(stderr, stderrColor, "[WARN]", "33", message, false);

    public void Error(string message) => WriteStatus(stderr, stderrColor, "[ERROR]", "31", message, false);

    /// <summary>結果の行（接頭辞なし）を stdout へ。</summary>
    public void Line(string text = "")
    {
        stdout.Write(Ascii(text));
        stdout.Write('\n');
        HasWrittenToStdout = true;
    }

    /// <summary>--help や --json の本体など、整形済みの文字列をそのまま stdout へ（ASCII であることは呼び出し側が保証する）。</summary>
    public void Raw(string text)
    {
        stdout.Write(text);
        HasWrittenToStdout = true;
    }

    public void ErrLine(string text = "")
    {
        stderr.Write(Ascii(text));
        stderr.Write('\n');
    }

    private void WriteStatus(TextWriter writer, bool color, string prefix, string? colorCode, string message, bool isStdout)
    {
        if (color && colorCode is not null)
        {
            writer.Write("\u001b[" + colorCode + "m" + prefix + Reset);
        }
        else
        {
            writer.Write(prefix);
        }

        writer.Write(' ');
        writer.Write(Ascii(message));
        writer.Write('\n');
        if (isStdout)
        {
            HasWrittenToStdout = true;
        }
    }

    /// <summary>ASCII の表示可能な文字以外（日本語・制御文字・改行）を ? にして 1 行にする。</summary>
    public static string Ascii(string text)
    {
        var builder = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            builder.Append(c is >= ' ' and <= '~' ? c : '?');
        }

        return builder.ToString();
    }
}
