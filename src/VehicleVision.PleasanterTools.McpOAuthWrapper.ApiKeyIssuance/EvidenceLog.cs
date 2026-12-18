using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

/// <summary>証左を書けなかった。書けないときは DB を更新しない。</summary>
public sealed class EvidenceWriteException(string message) : Exception(message);

/// <summary>
/// 発行の証左（追記のみの JSON Lines。ASCII、UTF-8 の BOM なし）。McpServer と同じ連鎖の形（#388）。
/// 各行の先頭に行番号（seq）と前の行の印（prev。先頭の行は "genesis"）を置き、末尾に秘密つきの印
/// mac = HMAC-SHA256(秘密, prev + "|" + mac を除いた行) を付ける。途中の行の書き換え・削除・差し込みは <see cref="Verify"/> で分かる。
/// 末尾の行の切り捨ては連鎖だけでは分からない（seq と外部への退避で補う）。
/// 書く間はファイルを独占して開き、別のプロセス・別のスレッドが同時に書いても連鎖が壊れないようにする。
/// キーの値・接続文字列・秘密・パスワードは書かない（キーは HMAC のフィンガープリントだけ）。
/// </summary>
public sealed class EvidenceLog(string path, byte[] secret)
{
    public const string Genesis = "genesis";
    private const int TailBytes = 64 * 1024;
    private const int OpenAttempts = 50;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        // BasicLatin 以外（と制御文字）は \uXXXX にする。ASCII だけの出力になる。
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.BasicLatin)
    };

    public string Path => path;

    /// <summary>1 行を追記する。書けなければ <see cref="EvidenceWriteException"/>。</summary>
    public async Task AppendAsync(IEnumerable<KeyValuePair<string, object?>> fields, CancellationToken cancellationToken = default)
    {
        try
        {
            var directory = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            await using var stream = await OpenExclusiveAsync(cancellationToken);
            var (seq, prev) = await ReadTailAsync(stream, cancellationToken);
            var body = Serialize([new("seq", seq + 1), new("prev", prev), .. fields.Where(f => f.Key is not ("seq" or "prev" or "mac"))]);
            var line = WithMac(body, Mac(secret, prev, body));
            stream.Seek(0, SeekOrigin.End);
            await stream.WriteAsync(Encoding.UTF8.GetBytes(line + "\n"), cancellationToken);
            await stream.FlushAsync(cancellationToken);
            stream.Flush(flushToDisk: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new EvidenceWriteException("The evidence log cannot be appended.");
        }
    }

    /// <summary>書けたら true。書けなければ false（理由は返さない）。</summary>
    public async Task<bool> TryAppendAsync(IEnumerable<KeyValuePair<string, object?>> fields, CancellationToken cancellationToken = default)
    {
        try
        {
            await AppendAsync(fields, cancellationToken);
            return true;
        }
        catch (EvidenceWriteException)
        {
            return false;
        }
    }

    /// <summary>連鎖と印を検証する。壊れた最初の行の番号（1 始まり）を返す。すべて正しければ null（ファイルがないときも null）。</summary>
    public static int? Verify(string path, byte[] secret)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        var prev = Genesis;
        var expected = 1L;
        var index = 0;
        foreach (var text in File.ReadLines(path, Encoding.UTF8))
        {
            index++;
            if (!TryParse(text, out var seq, out var linePrev, out var mac, out var body)
                || seq != expected || linePrev != prev
                || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Mac(secret, prev, body)), Encoding.ASCII.GetBytes(mac)))
            {
                return index;
            }

            prev = mac;
            expected++;
        }

        return null;
    }

    // mac は直列化した行（mac を除く）の末尾へ文字列として足す。検証は末尾の mac を文字列として外して計算し直す（再直列化に頼らない）。
    private static string WithMac(string body, string mac) => body[..^1] + ",\"mac\":\"" + mac + "\"}";

    private static bool TryParse(string text, out long seq, out string prev, out string mac, out string body)
    {
        seq = 0;
        prev = "";
        mac = "";
        body = "";
        try
        {
            using var document = JsonDocument.Parse(text);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("seq", out var seqElement) || !seqElement.TryGetInt64(out seq)
                || !root.TryGetProperty("prev", out var prevElement) || prevElement.ValueKind != JsonValueKind.String
                || !root.TryGetProperty("mac", out var macElement) || macElement.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            prev = prevElement.GetString()!;
            mac = macElement.GetString()!;
            var suffix = ",\"mac\":\"" + mac + "\"}";
            if (mac.Length != 64 || !mac.All(char.IsAsciiHexDigitLower) || !text.EndsWith(suffix, StringComparison.Ordinal))
            {
                return false;
            }

            body = text[..^suffix.Length] + "}";
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string Mac(byte[] key, string prev, string body)
        => Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(prev + "|" + body)));

    private static string Serialize(IEnumerable<KeyValuePair<string, object?>> fields)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JsonOptions.Encoder }))
        {
            writer.WriteStartObject();
            foreach (var (name, value) in fields)
            {
                writer.WritePropertyName(name);
                JsonSerializer.Serialize(writer, value, value?.GetType() ?? typeof(object), JsonOptions);
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    private async Task<FileStream> OpenExclusiveAsync(CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.Asynchronous);
            }
            catch (IOException) when (attempt < OpenAttempts)
            {
                await Task.Delay(100, cancellationToken);
            }
        }
    }

    // 末尾の行から seq と mac を読む。読めなければ、ログが壊れているので追記しない。
    private static async Task<(long Seq, string Prev)> ReadTailAsync(FileStream stream, CancellationToken cancellationToken)
    {
        if (stream.Length == 0)
        {
            return (0, Genesis);
        }

        var size = (int)Math.Min(stream.Length, TailBytes);
        var buffer = new byte[size];
        stream.Seek(-size, SeekOrigin.End);
        await stream.ReadExactlyAsync(buffer, cancellationToken);
        var tail = Encoding.UTF8.GetString(buffer).TrimEnd('\n', '\r');
        var last = tail[(tail.LastIndexOf('\n') + 1)..];
        if (!TryParse(last, out var seq, out _, out var mac, out _))
        {
            throw new IOException("The last line of the evidence log cannot be read.");
        }

        return (seq, mac);
    }

    /// <summary>証左の時刻の書式（UTC、往復可能な "O"）。</summary>
    public static string Time(DateTimeOffset now) => now.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
}
