using System.Text;
using System.Text.Json;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

internal static class McpJsonResponse
{
    internal const int MaxRequestBytes = 1024 * 1024;
    internal const int MaxSseCharacters = 4 * 1024 * 1024;

    internal static async Task<JsonElement?> BufferRequestAsync(HttpRequest request, MemoryStream buffer,
        CancellationToken cancellationToken)
    {
        if (request.ContentLength > MaxRequestBytes)
        {
            throw new BadHttpRequestException("MCP request is too large.", StatusCodes.Status413PayloadTooLarge);
        }

        var chunk = new byte[8192];
        int count;
        while ((count = await request.Body.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (buffer.Length + count > MaxRequestBytes)
            {
                throw new BadHttpRequestException("MCP request is too large.", StatusCodes.Status413PayloadTooLarge);
            }
            buffer.Write(chunk, 0, count);
        }

        buffer.Position = 0;
        try
        {
            using var document = JsonDocument.Parse(buffer.GetBuffer().AsMemory(0, (int)buffer.Length));
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new JsonException();
            }
            if (!document.RootElement.TryGetProperty("id", out var id))
            {
                return null;
            }
            if (id.ValueKind is not (JsonValueKind.String or JsonValueKind.Number or JsonValueKind.Null))
            {
                throw new JsonException();
            }
            return id.Clone();
        }
        catch (JsonException)
        {
            throw new BadHttpRequestException("Invalid MCP request.", StatusCodes.Status400BadRequest);
        }
    }

    internal static async Task<string?> FindAsync(Stream stream, JsonElement requestId, CancellationToken cancellationToken)
    {
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        var line = new StringBuilder();
        var data = new StringBuilder();
        var chunk = new char[4096];
        var total = 0;
        var afterCr = false;
        int count;
        while ((count = await reader.ReadAsync(chunk, cancellationToken)) > 0)
        {
            for (var index = 0; index < count; index++)
            {
                var character = chunk[index];
                if (++total > MaxSseCharacters)
                {
                    return null;
                }
                if (character == '\n' && afterCr)
                {
                    afterCr = false;
                    continue;
                }
                afterCr = character == '\r';
                if (character is not ('\n' or '\r'))
                {
                    line.Append(character);
                    continue;
                }
                if (line.Length != 0)
                {
                    var field = line.ToString();
                    if (field == "data" || field.StartsWith("data:", StringComparison.Ordinal))
                    {
                        var value = field.AsSpan(Math.Min(field.Length, 5));
                        if (!value.IsEmpty && value[0] == ' ')
                        {
                            value = value[1..];
                        }
                        data.Append(value).Append('\n');
                    }
                    line.Clear();
                    continue;
                }
                var json = data.ToString();
                data.Clear();
                if (string.IsNullOrWhiteSpace(json))
                {
                    continue;
                }
                try
                {
                    using var document = JsonDocument.Parse(json);
                    var message = document.RootElement;
                    if (message.ValueKind != JsonValueKind.Object || !message.TryGetProperty("jsonrpc", out var version)
                        || version.ValueKind != JsonValueKind.String || version.GetString() != "2.0"
                        || !message.TryGetProperty("id", out var id))
                    {
                        continue;
                    }
                    // このモードでは上流からの要求にクライアントが応答するための SSE がない。
                    if (message.TryGetProperty("method", out _))
                    {
                        return null;
                    }
                    if (JsonElement.DeepEquals(id, requestId)
                        && message.TryGetProperty("result", out _) != message.TryGetProperty("error", out _))
                    {
                        return json;
                    }
                }
                catch (JsonException)
                {
                    return null;
                }
            }
        }
        return null;
    }
}
