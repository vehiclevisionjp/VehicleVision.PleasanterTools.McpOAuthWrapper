using System.Net;
using System.Net.Http.Headers;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// 本体の createapikey への要求の結果。応答本文は読まないため、キーを含む情報は持たない。
public enum ApiKeyCreation
{
    // 2xx。ただし本体は失敗も 2xx で返し得るので、成否の判断には使わず、Users を読み直して確かめる。
    Accepted,
    // 401 またはログインへの転送（3xx）。Cookie が無効（未ログイン・期限切れ）。
    NotLoggedIn,
    // 403。API の禁止（テナント・利用者）や IP 制限。
    Forbidden,
    // それ以外のステータス、通信の失敗、タイムアウト。要求が本体で処理済みかどうかは分からない。
    Failed
}

public interface IPleasanterApiKeyCreator
{
    // 利用者の Cookie で本体の POST /users/createapikey を呼ぶ。応答本文は読まずに破棄する（本文にはキーが含まれる）。
    Task<ApiKeyCreation> CreateAsync(string cookieHeader, string? clientIp, CancellationToken cancellationToken);
}

// 規約 7 の特例 2(b)。DB へは書かず、本体が利用者として発行する。応答に含まれるキーは、読まずに捨てる。
// Cookie は呼び出しごとのヘッダーにだけ置き、共有の HTTP クライアントや Cookie コンテナへ保存しない。
public sealed class PleasanterApiKeyCreator : IPleasanterApiKeyCreator
{
    private readonly HttpClient _client;
    private readonly Uri _endpoint;

    public PleasanterApiKeyCreator(BridgeOptions options, HttpMessageHandler? handler = null)
    {
        // 専用のクライアント。中継用・本人確認用のクライアントとは共有しない。
        _client = new HttpClient(handler ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(5)
        })
        { Timeout = TimeSpan.FromSeconds(Math.Clamp(options.PleasanterSession.TimeoutSeconds, 1, 60)) };
        _endpoint = new Uri(new Uri(options.PleasanterUrl), "users/createapikey");
    }

    public async Task<ApiKeyCreation> CreateAsync(string cookieHeader, string? clientIp, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
        {
            // 画面の「作成」ボタンと同じ、ControlId だけのフォーム。
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["ControlId"] = "CreateApiKey" })
        };
        request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*"));
        if (!string.IsNullOrEmpty(clientIp))
        {
            request.Headers.TryAddWithoutValidation("X-Forwarded-For", clientIp);
        }

        try
        {
            // ヘッダーだけ読み、本文は読まずに破棄する。応答の Set-Cookie も利用者へ返さず、読まない。
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            return (int)response.StatusCode switch
            {
                >= 200 and < 300 => ApiKeyCreation.Accepted,
                // 本体は Cookie が無効なとき、ログインへの 302 を返す（実機 1.5.10.0）。401 を返す構成もある。
                401 or (>= 300 and < 400) => ApiKeyCreation.NotLoggedIn,
                403 => ApiKeyCreation.Forbidden,
                _ => ApiKeyCreation.Failed
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            // 例外のメッセージは記録しない（接続先の情報を含み得る）。
            return ApiKeyCreation.Failed;
        }
    }
}
