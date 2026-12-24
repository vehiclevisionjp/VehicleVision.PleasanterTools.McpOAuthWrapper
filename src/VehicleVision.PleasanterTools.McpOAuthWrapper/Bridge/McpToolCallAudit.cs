using System.Text.Json;
using System.Text.RegularExpressions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 成功した MCP のツール呼び出し（tools/call）の監査（#438）。AuditToolCalls が true のときだけ使う。
/// 中継する要求本文を、流しながら上限までメモリへ写し取って読む（ディスクへは書かない。中継の動きは変えない）。
/// ログに残すのはツール名と結果の区分だけで、引数・応答・資格情報は残さない。
/// </summary>
internal static partial class McpToolCallAudit
{
    internal const int MaxCapturedBytes = 1024 * 1024;
    internal const string UnknownTool = "(unknown)";
    internal const string InvalidTool = "(invalid)";
    private const int MaxListed = 10;

    internal static readonly EventId AuditEvent = new(2240, "McpToolCallAudit");

    // ツール名はクライアントが自由に書ける。ログの偽装や、秘密の書き写しを避けるため、短い識別子の形だけを残す。
    [GeneratedRegex(@"^[A-Za-z0-9_.-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ToolName();

    /// <summary>
    /// 写し取った本文からツール呼び出しを調べる。tools/call がなければ null。
    /// 本文が上限で切れた・読めないために呼び出しの有無が分からないときは、取りこぼさないよう (unknown) として返す。
    /// 大文字小文字の違う項目や重複した項目は、上流がどれを使うか分からないため、すべて拾う。
    /// </summary>
    internal static string? Describe(ReadOnlySpan<byte> body, bool complete)
    {
        var reader = new Utf8JsonReader(body, isFinalBlock: complete, default);
        var tools = new List<string>();
        var call = false;
        // 開いている入れ物ごとの、直前の項目名。
        var path = new List<string>();
        var property = "";
        var callsInMessage = false;
        var namesInMessage = new List<string>();
        var messageDepth = 0;
        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                    case JsonTokenType.StartArray:
                        path.Add(property);
                        property = "";
                        // バッチ（配列）の中の要求は、1 段深い。
                        if (path.Count == 1)
                        {
                            messageDepth = reader.TokenType == JsonTokenType.StartArray ? 2 : 1;
                        }

                        break;
                    case JsonTokenType.EndObject:
                    case JsonTokenType.EndArray:
                        if (path.Count == messageDepth)
                        {
                            Close();
                        }

                        if (path.Count > 0)
                        {
                            path.RemoveAt(path.Count - 1);
                        }

                        break;
                    case JsonTokenType.PropertyName:
                        property = reader.GetString() ?? "";
                        break;
                    case JsonTokenType.String:
                        if (path.Count == messageDepth && Is(property, "method"))
                        {
                            callsInMessage |= Is(reader.GetString(), "tools/call");
                        }
                        else if (path.Count == messageDepth + 1 && Is(path[^1], "params") && Is(property, "name"))
                        {
                            var name = reader.GetString() ?? "";
                            namesInMessage.Add(ToolName().IsMatch(name) ? name : InvalidTool);
                        }

                        break;
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            complete = false;
        }

        Close();
        if (!call)
        {
            return complete ? null : UnknownTool;
        }

        return tools.Count == 0 ? UnknownTool : string.Join(',', tools.Distinct(StringComparer.Ordinal).Take(MaxListed));

        void Close()
        {
            if (callsInMessage)
            {
                call = true;
                tools.AddRange(namesInMessage);
            }

            callsInMessage = false;
            namesInMessage.Clear();
        }

        static bool Is(string? value, string expected) => string.Equals(value, expected, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>JSON へ変換した応答（EnableSse=false）の結果の区分。中身は残さない。</summary>
    internal static string Classify(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.TryGetProperty("error", out _))
            {
                return "rpc_error";
            }

            return root.TryGetProperty("result", out var result) && result.ValueKind == JsonValueKind.Object
                && result.TryGetProperty("isError", out var isError) && isError.ValueKind == JsonValueKind.True
                ? "tool_error" : "success";
        }
        catch (JsonException)
        {
            return "unverified";
        }
    }

    /// <summary>読み出された分を上限まで写し取る、要求本文の中継。</summary>
    internal sealed class CapturingStream(Stream inner) : Stream
    {
        private readonly MemoryStream captured = new();
        private bool truncated;
        private bool ended;

        public string? Describe() => McpToolCallAudit.Describe(captured.GetBuffer().AsSpan(0, (int)captured.Length), ended && !truncated);

        private void Capture(ReadOnlySpan<byte> read, int requested)
        {
            if (read.Length == 0)
            {
                ended |= requested > 0;
                return;
            }

            var room = (int)Math.Min(read.Length, MaxCapturedBytes - captured.Length);
            captured.Write(read[..room]);
            truncated |= room < read.Length;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var count = await inner.ReadAsync(buffer, cancellationToken);
            Capture(buffer.Span[..count], buffer.Length);
            return count;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = inner.Read(buffer, offset, count);
            Capture(buffer.AsSpan(offset, read), count);
            return read;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
