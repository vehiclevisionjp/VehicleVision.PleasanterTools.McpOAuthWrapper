using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer;

/// <summary>監査ファイルへ書けなかった。書けないときは DB を更新しない。</summary>
public sealed class AuditWriteException(string message) : Exception(message);

/// <summary>
/// 監査ログ（追記、1 行 1 件の JSON、ASCII。UTF-8 の BOM なし）。
/// 実行者（OS ユーザー名）・日時（UTC）・方式（bulk-issue-tool）を毎行に付ける。API キーは渡せない作りにし、記録しない。
/// </summary>
public sealed class AuditLog : IDisposable
{
    public const string Method = "bulk-issue-tool";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        // BasicLatin 以外（と制御文字）は \uXXXX にする。ASCII だけの出力になる。
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.BasicLatin)
    };

    private readonly StreamWriter? writer;
    private readonly string operatorName;
    private readonly TimeProvider clock;

    private AuditLog(StreamWriter? writer, string operatorName, TimeProvider clock)
    {
        this.writer = writer;
        this.operatorName = operatorName;
        this.clock = clock;
    }

    public string OperatorName => operatorName;

    /// <summary>ファイルを開く（追記）。path が null ならファイルには書かない。</summary>
    public static AuditLog Open(string? path, string operatorName, TimeProvider clock)
    {
        if (path is null)
        {
            return new AuditLog(null, operatorName, clock);
        }

        try
        {
            var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
            var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };
            return new AuditLog(writer, operatorName, clock);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new AuditWriteException("The audit log file cannot be opened for append.");
        }
    }

    public void Write(string eventName, IEnumerable<KeyValuePair<string, object?>>? fields = null)
    {
        var entry = new Dictionary<string, object?>
        {
            ["time"] = clock.GetUtcNow().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
            ["event"] = eventName,
            ["method"] = Method,
            ["operator"] = operatorName
        };
        if (fields is not null)
        {
            foreach (var field in fields)
            {
                entry[field.Key] = field.Value;
            }
        }

        if (writer is null)
        {
            return;
        }

        try
        {
            writer.WriteLine(JsonSerializer.Serialize(entry, JsonOptions));
        }
        catch (IOException)
        {
            throw new AuditWriteException("The audit log file cannot be written.");
        }
    }

    public void Dispose() => writer?.Dispose();
}
