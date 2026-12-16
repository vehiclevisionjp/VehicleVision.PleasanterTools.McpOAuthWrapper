using System.Text;
using System.Text.Json;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public sealed class McpToolPolicy(BridgeOptions options, AccessGate access)
{
    private readonly McpToolSetOptions[] sets = [.. options.ToolSets];

    internal bool Enabled => sets.Length > 0;
    internal bool NeedsDeptColumn => sets.Any(set => set.AccessRules.NeedsDeptColumn);
    internal bool UsesTenantManagers => sets.Any(set => set.AccessRules.UsesTenantManagers);

    internal static void Validate(BridgeOptions options)
    {
        if (options.EnableSse && options.ToolSets.Count > 0)
        {
            throw new InvalidOperationException("ToolSets の利用には EnableSse=false が必要です。");
        }

        foreach (var set in options.ToolSets)
        {
            var problems = set.AccessRules.Validate();
            if (set.AccessRules.Allow.IsEmpty || set.Tools.Count == 0
                || set.Tools.Any(name => string.IsNullOrWhiteSpace(name) || name.Any(char.IsWhiteSpace)) || problems.Count > 0)
            {
                throw new InvalidOperationException("ToolSets には有効なツール名と許可条件が必要です。 " + string.Join(" ", problems));
            }
        }
    }

    internal async Task<HashSet<string>> GetAllowedToolsAsync(PleasanterUser user, CancellationToken cancellationToken)
    {
        var decisions = await access.EvaluateAsync(user, sets.Select(set => set.AccessRules).ToArray(), cancellationToken);
        var allowed = new HashSet<string>(StringComparer.Ordinal);
        var denied = new HashSet<string>(StringComparer.Ordinal);
        for (var index = 0; index < sets.Length; index++)
        {
            var decision = decisions[index];
            if (decision.IsAllowed)
            {
                allowed.UnionWith(sets[index].Tools);
            }
            else if (decision.Reason != AccessReason.NotInAllowList)
            {
                denied.UnionWith(sets[index].Tools);
            }
        }
        allowed.ExceptWith(denied);
        return allowed;
    }

    internal static (bool List, string? Tool) ReadRequest(MemoryStream buffer, JsonElement? id)
    {
        using var document = JsonDocument.Parse(buffer.GetBuffer().AsMemory(0, (int)buffer.Length));
        var request = document.RootElement;
        if (HasUniqueProperties(request) && request.TryGetProperty("method", out var method) && method.ValueKind == JsonValueKind.String)
        {
            if (string.Equals(method.GetString(), "tools/list", StringComparison.OrdinalIgnoreCase))
            {
                if (id.HasValue)
                {
                    return (true, null);
                }
            }
            else if (!string.Equals(method.GetString(), "tools/call", StringComparison.OrdinalIgnoreCase))
            {
                return (false, null);
            }
            else if (id.HasValue && request.TryGetProperty("params", out var args) && HasUniqueProperties(args)
                && args.TryGetProperty("name", out var name) && name.ValueKind == JsonValueKind.String)
            {
                return (false, name.GetString());
            }
        }
        throw new BadHttpRequestException("Invalid MCP request.", StatusCodes.Status400BadRequest);
    }

    internal static async Task<string?> FilterListAsync(HttpContent content, string? json, JsonElement id,
        HashSet<string> allowed, CancellationToken cancellationToken)
    {
        try
        {
            using var document = json is null ? await ReadJsonAsync(content, cancellationToken) : JsonDocument.Parse(json);
            var root = document.RootElement;
            if (!HasUniqueProperties(root) || !root.TryGetProperty("id", out var responseId)
                || !JsonElement.DeepEquals(id, responseId)
                || !root.TryGetProperty("jsonrpc", out var version) || version.ValueKind != JsonValueKind.String
                || version.GetString() != "2.0" || root.TryGetProperty("method", out _))
            {
                return null;
            }
            if (!root.TryGetProperty("result", out var result))
            {
                return root.TryGetProperty("error", out _) ? root.GetRawText() : null;
            }
            if (root.TryGetProperty("error", out _) || !HasUniqueProperties(result)
                || !result.TryGetProperty("tools", out var tools) || tools.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            using var output = new MemoryStream();
            using (var writer = new Utf8JsonWriter(output))
            {
                writer.WriteStartObject();
                foreach (var property in root.EnumerateObject())
                {
                    if (!property.NameEquals("result"))
                    {
                        property.WriteTo(writer);
                        continue;
                    }
                    writer.WriteStartObject("result");
                    foreach (var field in result.EnumerateObject())
                    {
                        if (!field.NameEquals("tools"))
                        {
                            field.WriteTo(writer);
                            continue;
                        }
                        writer.WriteStartArray("tools");
                        foreach (var tool in tools.EnumerateArray())
                        {
                            if (HasUniqueProperties(tool) && tool.TryGetProperty("name", out var name)
                                && name.ValueKind == JsonValueKind.String && allowed.Contains(name.GetString()!))
                            {
                                tool.WriteTo(writer);
                            }
                        }
                        writer.WriteEndArray();
                    }
                    writer.WriteEndObject();
                }
                writer.WriteEndObject();
            }
            return Encoding.UTF8.GetString(output.GetBuffer().AsSpan(0, (int)output.Length));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool HasUniqueProperties(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return false;
        }
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return element.EnumerateObject().All(property => names.Add(property.Name));
    }

    private static async Task<JsonDocument> ReadJsonAsync(HttpContent content, CancellationToken cancellationToken)
    {
        const int maxBytes = McpJsonResponse.MaxSseCharacters;
        if (content.Headers.ContentLength > maxBytes
            || content.Headers.ContentEncoding.Any(encoding => !encoding.Equals("identity", StringComparison.OrdinalIgnoreCase)))
        {
            throw new JsonException();
        }
        using var stream = await content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int count;
        while ((count = await stream.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (buffer.Length + count > maxBytes)
            {
                throw new JsonException();
            }
            buffer.Write(chunk, 0, count);
        }
        return JsonDocument.Parse(buffer.ToArray());
    }
}
