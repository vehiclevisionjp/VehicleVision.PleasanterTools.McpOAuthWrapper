// #211 同一ドメイン構成の検証専用プローブ。ラッパー本体の実装ではない。
// 利用者の Cookie を、指定した名前だけ Pleasanter の API へ渡し、結果の要約を返す。
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://0.0.0.0:8080");
var app = builder.Build();
var pleasanter = (Environment.GetEnvironmentVariable("PLEASANTER_URL") ?? "http://vv211-pleasanter:8080").TrimEnd('/');
var http = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false });

string? CookieHeader(HttpRequest req, string? names)
{
    var all = req.Cookies.ToList();
    if (!string.IsNullOrEmpty(names) && names != "*")
    {
        var set = names.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.Ordinal);
        all = all.Where(c => set.Contains(c.Key) || set.Any(s => s.EndsWith('*') && c.Key.StartsWith(s[..^1], StringComparison.Ordinal))).ToList();
    }
    return all.Count == 0 ? null : string.Join("; ", all.Select(c => c.Key + "=" + c.Value));
}

async Task<object> Call(HttpRequest req, string path, string body, string? names, bool mask)
{
    using var msg = new HttpRequestMessage(HttpMethod.Post, pleasanter + path)
    {
        Content = new StringContent(body, Encoding.UTF8, req.Query.TryGetValue("ct", out var ct) ? ct.ToString() : "application/json"),
    };
    var cookie = CookieHeader(req, names);
    if (cookie != null) { msg.Headers.TryAddWithoutValidation("Cookie", cookie); }
    if (req.Query.TryGetValue("xrw", out _)) { msg.Headers.TryAddWithoutValidation("X-Requested-With", "XMLHttpRequest"); }
    if (req.Query.TryGetValue("xff", out var xff)) { msg.Headers.TryAddWithoutValidation("X-Forwarded-For", xff.ToString()); }
    using var res = await http.SendAsync(msg);
    var text = await res.Content.ReadAsStringAsync();
    var setCookies = res.Headers.TryGetValues("Set-Cookie", out var sc) ? sc.Select(s => s.Split('=')[0]).ToArray() : Array.Empty<string>();
    object? summary = null;
    try
    {
        using var doc = JsonDocument.Parse(text);
        var root = doc.RootElement;
        if (root.ValueKind == JsonValueKind.Object)
        {
            string? Str(JsonElement e, string n) => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(n, out var v) ? v.ToString() : null;
            var response = root.TryGetProperty("Response", out var r) ? r : default;
            var data = response.ValueKind == JsonValueKind.Object && response.TryGetProperty("Data", out var d) && d.ValueKind == JsonValueKind.Array && d.GetArrayLength() > 0 ? d[0] : default;
            summary = new
            {
                StatusCode = Str(root, "StatusCode"),
                Message = Str(root, "Message"),
                TotalCount = Str(response, "TotalCount"),
                UserId = Str(data, "UserId"),
                LoginId = Str(data, "LoginId"),
                Keys = root.EnumerateObject().Select(p => p.Name).ToArray(),
            };
        }
    }
    catch (JsonException) { }
    var location = res.Headers.Location?.ToString();
    return new
    {
        sentCookieNames = cookie?.Split("; ").Select(c => c.Split('=')[0]).ToArray() ?? Array.Empty<string>(),
        http = (int)res.StatusCode,
        location,
        upstreamSetCookieNames = setCookies,
        summary,
        bodyHasHex128 = System.Text.RegularExpressions.Regex.IsMatch(text, "[0-9a-f]{128}"),
        bodyLength = text.Length,
        bodyHead = mask ? "(masked)" : (summary == null ? text[..Math.Min(300, text.Length)] : null),
    };
}

const string OwnBody = """{"ApiVersion":1.1,"View":{"ColumnFilterHash":{"UserId":"[\"Own\"]"}}}""";

// 本人確認。?names=a,b で転送する Cookie を限定（* は全部）。?body= で本文差し替え可
app.MapMethods("/wrapper/whoami", new[] { "GET", "POST" }, async (HttpRequest req) =>
    Results.Json(await Call(req, "/api/users/get", req.Query.TryGetValue("body", out var b) ? b.ToString() : OwnBody, req.Query["names"], false)));

// 任意の Pleasanter の POST を利用者の Cookie で呼ぶ（検証専用）。?path=/users/createapikey
app.MapPost("/wrapper/call", async (HttpRequest req) =>
{
    using var sr = new StreamReader(req.Body);
    var body = await sr.ReadToEndAsync();
    var path = req.Query["path"].ToString();
    return Results.Json(await Call(req, path, body, req.Query["names"], req.Query.ContainsKey("mask")));
});

// ラッパーが内部経路で Pleasanter の /mcp を呼ぶ想定の検証（X-Api-Key を付けて中継）
app.MapPost("/wrapper/mcp-internal", async (HttpRequest req) =>
{
    using var sr = new StreamReader(req.Body);
    using var msg = new HttpRequestMessage(HttpMethod.Post, pleasanter + "/mcp") { Content = new StringContent(await sr.ReadToEndAsync(), Encoding.UTF8, "application/json") };
    msg.Headers.TryAddWithoutValidation("X-API-Key", req.Headers["X-Api-Key"].ToString());
    msg.Headers.TryAddWithoutValidation("Accept", "application/json, text/event-stream");
    using var res = await http.SendAsync(msg);
    var text = await res.Content.ReadAsStringAsync();
    return Results.Json(new { http = (int)res.StatusCode, contentType = res.Content.Headers.ContentType?.ToString(), head = text[..Math.Min(200, text.Length)] });
});

// 受け取った Cookie 名とパスを返す（サブパス・接頭辞の検証用）
app.Map("/{**rest}", (HttpRequest req) => Results.Json(new
{
    servedBy = "probe",
    method = req.Method,
    path = req.Path.Value,
    query = req.QueryString.Value,
    host = req.Host.Value,
    xForwarded = new { @for = req.Headers["X-Forwarded-For"].ToString(), proto = req.Headers["X-Forwarded-Proto"].ToString(), host = req.Headers["X-Forwarded-Host"].ToString(), prefix = req.Headers["X-Forwarded-Prefix"].ToString() },
    cookieNames = req.Cookies.Keys.ToArray(),
}));

app.Run();
