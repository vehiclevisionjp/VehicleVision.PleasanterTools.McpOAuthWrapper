using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public enum SessionCheck
{
    // 本人を確認できた。
    Verified,
    // 未ログイン（Cookie なし・期限切れ・別ホストで届かない場合を含む）。
    NotLoggedIn,
    // API が使えない（テナントの無効化・利用者の禁止・IP 制限）。内部ログでは区別し、利用者には一般的な案内にする。
    ApiUnavailable,
    // 想定外の応答（形式・件数・ステータス）や通信の失敗。
    Failed
}

// 本人確認の結果。応答本文は保持せず、確認できた ID・ログイン ID だけを持つ。
public sealed record SessionResult(SessionCheck Status, int UserId = 0, string LoginId = "", int? TenantId = null);

public interface IPleasanterSessionVerifier
{
    // cookieHeader は転送を許した Cookie だけを組み立てた値。clientIp は信頼できるプロキシ経由で得た利用者の IP（なければ null）。
    Task<SessionResult> VerifyAsync(string cookieHeader, string? clientIp, CancellationToken cancellationToken);
}

// 利用者の Cookie で Pleasanter の POST /api/users/get（UserId: Own）を呼び、本人を確かめる。
// Cookie は呼び出しごとのヘッダーにだけ置く。共有の HTTP クライアントや Cookie コンテナへは保存しない。
public sealed class PleasanterSessionVerifier : IPleasanterSessionVerifier
{
    private const string OwnBody = """{"ApiVersion":1.1,"View":{"ColumnFilterHash":{"UserId":"[\"Own\"]"}}}""";
    private const int MaxResponseBytes = 262144;

    private readonly HttpClient _client;
    private readonly Uri _endpoint;

    public PleasanterSessionVerifier(BridgeOptions options, HttpMessageHandler? handler = null)
    {
        // 専用のクライアント。YARP の中継用クライアントとは共有しない。
        _client = new HttpClient(handler ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(5)
        })
        { Timeout = TimeSpan.FromSeconds(Math.Clamp(options.PleasanterSession.TimeoutSeconds, 1, 60)) };
        _endpoint = new Uri(new Uri(options.PleasanterUrl), "api/users/get");
    }

    public async Task<SessionResult> VerifyAsync(string cookieHeader, string? clientIp, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
        {
            Content = new StringContent(OwnBody, Encoding.UTF8, "application/json")
        };
        request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        // 信頼できるプロキシ経由で得た利用者の IP だけを渡す。Pleasanter の IP 制限は、この値を利用者の IP として評価する。
        if (!string.IsNullOrEmpty(clientIp))
        {
            request.Headers.TryAddWithoutValidation("X-Forwarded-For", clientIp);
        }

        try
        {
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            // 応答の Set-Cookie は利用者へ返さず、読まない。
            switch ((int)response.StatusCode)
            {
                case 401:
                    return new SessionResult(SessionCheck.NotLoggedIn);
                case 403:
                    return new SessionResult(SessionCheck.ApiUnavailable);
                case 200:
                    return Parse(await ReadLimitedAsync(response.Content, cancellationToken));
                default:
                    return new SessionResult(SessionCheck.Failed);
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            return new SessionResult(SessionCheck.Failed);
        }
    }

    // 応答は 1 件の本人行だけのはずなので、大きい応答は読まずに拒否する。
    private static async Task<byte[]?> ReadLimitedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (buffer.Length + read > MaxResponseBytes)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    // 応答の検証: ステータス（本文の StatusCode）、件数（TotalCount と Data が 1 件）、ID（正の整数）、
    // テナント（含まれていれば呼び出し側の TenantId と照合できるように返す）。
    internal static SessionResult Parse(byte[]? body)
    {
        if (body is null)
        {
            return new SessionResult(SessionCheck.Failed);
        }

        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !Number(root, "StatusCode", out var status) || status != 200
                || !root.TryGetProperty("Response", out var response) || response.ValueKind != JsonValueKind.Object
                || !Number(response, "TotalCount", out var total) || total != 1
                || !response.TryGetProperty("Data", out var data) || data.ValueKind != JsonValueKind.Array || data.GetArrayLength() != 1)
            {
                return new SessionResult(SessionCheck.Failed);
            }

            var row = data[0];
            if (row.ValueKind != JsonValueKind.Object || !Number(row, "UserId", out var userId) || userId is <= 0 or > int.MaxValue)
            {
                return new SessionResult(SessionCheck.Failed);
            }

            int? tenant = null;
            if (row.TryGetProperty("TenantId", out _))
            {
                if (!Number(row, "TenantId", out var tenantId) || tenantId is <= 0 or > int.MaxValue)
                {
                    return new SessionResult(SessionCheck.Failed);
                }

                tenant = (int)tenantId;
            }

            var loginId = row.TryGetProperty("LoginId", out var login) && login.ValueKind == JsonValueKind.String ? login.GetString() ?? "" : "";
            return new SessionResult(SessionCheck.Verified, (int)userId, loginId, tenant);
        }
        catch (JsonException)
        {
            return new SessionResult(SessionCheck.Failed);
        }
    }

    // 数値または数字だけの文字列を受け付ける（Pleasanter は ID を数値で返すが、文字列でも解釈する）。
    private static bool Number(JsonElement element, string name, out long value)
    {
        value = 0;
        if (!element.TryGetProperty(name, out var property))
        {
            return false;
        }

        return property.ValueKind switch
        {
            JsonValueKind.Number => property.TryGetInt64(out value),
            JsonValueKind.String => long.TryParse(property.GetString(), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out value),
            _ => false
        };
    }
}

// 転送する Cookie を限定して組み立てる。名前の完全一致（と分割された名前）以外は渡さない。
public static class PleasanterSessionCookies
{
    private const int MaxLength = 8192;

    // 要求の Cookie ヘッダーから、許可した名前だけを取り出して 1 つの値にする。該当がなければ null。
    public static string? Select(IEnumerable<string> headers, string cookieName)
    {
        var picked = new List<string>();
        foreach (var header in headers)
        {
            foreach (var part in header.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var separator = part.IndexOf('=');
                if (separator <= 0)
                {
                    continue;
                }

                var name = part[..separator];
                var value = part[(separator + 1)..];
                if (!Allowed(name, cookieName) || !SafeValue(value))
                {
                    continue;
                }

                picked.Add(part);
            }
        }

        var result = string.Join("; ", picked);
        return picked.Count == 0 || result.Length > MaxLength ? null : result;
    }

    // ASP.NET Core の分割 Cookie は、元の名前に C1, C2... を付ける。
    private static bool Allowed(string name, string cookieName) =>
        string.Equals(name, cookieName, StringComparison.Ordinal)
        || (name.Length > cookieName.Length && name.StartsWith(cookieName, StringComparison.Ordinal)
            && name[cookieName.Length] == 'C' && name.AsSpan(cookieName.Length + 1).Length is > 0 and <= 3
            && name.AsSpan(cookieName.Length + 1).ToString().All(char.IsAsciiDigit));

    // 制御文字・空白・区切りを含む値は渡さない。
    private static bool SafeValue(string value) => value.Length > 0 && value.All(c => c is > ' ' and < (char)0x7F and not ';' and not ',' and not '\\');
}
