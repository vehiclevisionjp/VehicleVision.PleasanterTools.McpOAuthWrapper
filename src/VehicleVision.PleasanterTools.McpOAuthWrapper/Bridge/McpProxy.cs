using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using OpenIddict.Abstractions;
using Yarp.ReverseProxy.Forwarder;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public sealed class McpProxy(IPleasanterUserStore users, BridgeOptions options, IHttpForwarder forwarder,
    HttpMessageInvoker client, SessionBinding sessions, Microsoft.Extensions.Localization.IStringLocalizer<UiText> text,
    IAccessGate access, McpRateLimiter rateLimiter, ILogger<McpProxy> logger, McpToolPolicy toolPolicy, AccessTokenStamps stamps,
    ContractIpRestriction contractIp)
{
    public async Task ForwardAsync(HttpContext context)
    {
        rateLimiter.RecordAuthenticatedRequest();
        var cancellationToken = context.RequestAborted;
        if (!context.User.HasScope("mcp"))
        {
            context.Response.StatusCode = 403;
            context.Response.Headers.WWWAuthenticate = "Bearer error=\"insufficient_scope\", scope=\"mcp\"";
            return;
        }
        if (!TryIdentity(context.User, out var tenantId, out var userId, out var ownerId) || tenantId != options.TenantId)
        { context.Response.StatusCode = 401; return; }
        var user = await users.FindForAccessRulesAsync(tenantId, userId, toolPolicy.NeedsDeptColumn || rateLimiter.NeedsDeptColumn,
            toolPolicy.UsesTenantManagers, cancellationToken);
        if (user is null || !user.CanUseApi(options.DatabaseNow)
            || Stamp(user.ApiKey) != stamps.Read(context.User, "api_key_stamp"))
        { context.Response.StatusCode = 401; return; }
        // 本人と別のアカウントを指すトークン（共通アカウントの廃止前に発行されたもの）は通さず、接続し直してもらう（#301）。
        if (ownerId != userId)
        {
            logger.LogInformation("共通アカウントの廃止により MCP 通信を拒否しました（接続し直しが必要。UserId {UserId}、KeyOwnerId {OwnerId}）。", userId, ownerId);
            context.Response.StatusCode = 401;
            return;
        }
        // 毎回 DB の最新値を読む。OAuth DB、トークン、セッションに API キーを格納しない。
        if (string.IsNullOrWhiteSpace(user.ApiKey) || Stamp(user.ApiKey) != stamps.Read(context.User, "key_owner_stamp"))
        {
            await Results.Problem(statusCode: 403, title: text["Unavailable"].Value,
                detail: text["UnavailableHelp"].Value).ExecuteAsync(context);
            return;
        }
        // テナントの許可 IP アドレス。通信のたびに確かめる（OAuth・API キーの直接接続・外部 IdP のトークンのすべて）。
        var ipVerdict = await contractIp.CheckAsync(userId, context.Connection.RemoteIpAddress, "mcp", cancellationToken);
        if (ipVerdict != ContractIpVerdict.Allowed)
        {
            await (ipVerdict == ContractIpVerdict.Denied
                ? Results.Problem(statusCode: 403, title: text["AccessDenied"].Value)
                : Results.Problem(statusCode: 503, title: text["Unavailable"].Value)).ExecuteAsync(context);
            return;
        }
        // 許可・拒否リスト。通信のたびに判定し、拒否した人は次の要求から止まる（理由は応答で区別せず、ログに分類だけ残す）。
        var verdict = await access.CheckAsync(user, cancellationToken);
        if (!verdict.IsAllowed)
        {
            logger.LogInformation("許可・拒否リストにより MCP 通信を拒否しました（分類 {Reason}、UserId {UserId}）。",
                verdict.Reason, userId);
            await Results.Problem(statusCode: 403, title: text["AccessDenied"].Value).ExecuteAsync(context);
            return;
        }
        // 流量制限（許可・拒否の後）。数えるのはログインした本人の数値 UserId。同時実行の枠は通信が終わる（SSE の切断・例外を含む）まで保持する。
        using var rateLease = await rateLimiter.AcquireAsync(user, cancellationToken);
        if (!rateLease.IsAcquired)
        {
            await McpRateLimiter.WriteRejectedAsync(context, rateLease);
            return;
        }
        // MCP セッションを利用者・API キー所有者・OAuth クライアントに結び付ける。
        var binding = $"{tenantId}:{userId}:{ownerId}:{context.User.GetPresenters().SingleOrDefault()}";
        string? upstreamSession = null;
        if (context.Request.Headers.TryGetValue("Mcp-Session-Id", out var session))
        {
            upstreamSession = session.Count == 1 ? sessions.Unwrap(session.ToString(), binding) : null;
            if (upstreamSession is null) { context.Response.StatusCode = 403; return; }
        }
        var request = context.Request;
        if (!options.EnableSse && HttpMethods.IsGet(request.Method))
        {
            context.Response.Headers.Allow = "POST, DELETE";
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            return;
        }

        var convertResponse = !options.EnableSse && HttpMethods.IsPost(request.Method);
        using var deadline = convertResponse ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken) : null;
        deadline?.CancelAfter(TimeSpan.FromSeconds(25));
        var forwardToken = deadline?.Token ?? cancellationToken;

        var originalBody = request.Body;
        // 成功したツール呼び出しの監査（#438。既定は無効）。
        var audit = options.AuditToolCalls && HttpMethods.IsPost(request.Method);
        var encodedRequest = audit && PayloadLength(request.Headers, 0) is null;
        McpToolCallAudit.CapturingStream? capture = null;
        using var bufferedBody = convertResponse ? new MemoryStream() : null;
        try
        {
            JsonElement? requestId = null;
            HashSet<string>? listTools = null;
            if (bufferedBody is not null)
            {
                if (toolPolicy.Enabled && PayloadLength(request.Headers, 0) is null)
                {
                    context.Response.StatusCode = StatusCodes.Status415UnsupportedMediaType;
                    return;
                }
                requestId = await McpJsonResponse.BufferRequestAsync(request, bufferedBody, forwardToken);
                request.Body = bufferedBody;
                if (toolPolicy.Enabled)
                {
                    var (list, tool) = McpToolPolicy.ReadRequest(bufferedBody, requestId);
                    if (list || tool is not null)
                    {
                        var allowed = await toolPolicy.GetAllowedToolsAsync(user, forwardToken);
                        if (tool is not null && !allowed.Contains(tool))
                        {
                            context.Response.StatusCode = StatusCodes.Status403Forbidden;
                            await context.Response.WriteAsJsonAsync(new
                            {
                                jsonrpc = "2.0",
                                id = requestId,
                                error = new { code = -32000, message = text["AccessDenied"].Value }
                            }, forwardToken);
                            return;
                        }
                        listTools = list ? allowed : null;
                    }
                }
            }

            if (audit && !encodedRequest && bufferedBody is null)
            {
                // 逐次の中継では本文を先に読み切らず、流れた分を写し取る。
                capture = new McpToolCallAudit.CapturingStream(request.Body);
                request.Body = capture;
            }

            var transformer = new KeyTransformer(user.ApiKey, ForwardedClientIp(context), upstreamSession, binding, sessions, convertResponse, requestId, listTools);
            var error = await forwarder.SendAsync(context, options.PleasanterUrl, client,
                new ForwarderRequestConfig { ActivityTimeout = TimeSpan.FromMinutes(10) }, transformer, forwardToken);
            // 上流が 2xx で応答を始めたツール呼び出しを残す（途中で切れても、上流では実行されているため残す）。
            if (audit && context.Response.StatusCode is >= 200 and < 300 && (error == ForwarderError.None || context.Response.HasStarted))
            {
                var tool = encodedRequest ? McpToolCallAudit.UnknownTool
                    : capture is not null ? capture.Describe()
                    : McpToolCallAudit.Describe(bufferedBody!.GetBuffer().AsSpan(0, (int)bufferedBody.Length), complete: true);
                if (tool is not null)
                {
                    logger.LogInformation(McpToolCallAudit.AuditEvent,
                        "MCP のツール呼び出しを中継しました（ツール {Tool}、結果 {Result}、TenantId {TenantId}、UserId {UserId}、クライアント {ClientId}、接続元 {Ip}）。",
                        tool, error == ForwarderError.None ? transformer.ResultCategory : "interrupted", tenantId, userId,
                        context.User.GetPresenters().SingleOrDefault(), context.Connection.RemoteIpAddress);
                }
            }
            if (error == ForwarderError.None && context.Response.StatusCode is >= 200 and < 300)
            {
                var response = context.Response;
                var requestSize = HttpMethods.IsPost(request.Method)
                    ? PayloadLength(request.Headers, bufferedBody?.Length ?? request.ContentLength)
                    : 0;
                var responseSize = response.StatusCode == StatusCodes.Status204NoContent
                    ? 0 : PayloadLength(response.Headers, response.ContentLength);
                rateLimiter.RecordPayload(requestSize, responseSize);
            }
            if (error != ForwarderError.None && !context.Response.HasStarted && !cancellationToken.IsCancellationRequested)
            {
                context.Response.StatusCode = deadline?.IsCancellationRequested == true
                    ? StatusCodes.Status504GatewayTimeout : StatusCodes.Status502BadGateway;
            }
        }
        catch (BadHttpRequestException exception) when (convertResponse && !context.Response.HasStarted)
        {
            context.Response.StatusCode = exception.StatusCode;
        }
        catch (OperationCanceledException) when (deadline?.IsCancellationRequested == true
            && !cancellationToken.IsCancellationRequested && !context.Response.HasStarted)
        {
            context.Response.StatusCode = StatusCodes.Status504GatewayTimeout;
        }
        finally
        {
            if (bufferedBody is not null || capture is not null)
            {
                request.Body = originalBody;
            }
        }
    }

    private static long? PayloadLength(IHeaderDictionary headers, long? length) =>
        !headers.TryGetValue("Content-Encoding", out var encoding)
        || string.Equals(encoding.ToString(), "identity", StringComparison.OrdinalIgnoreCase) ? length : null;

    public static string Stamp(string hash) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(hash)));

    public static bool TryIdentity(ClaimsPrincipal principal, out int tenant, out int user, out int owner)
    {
        tenant = user = owner = 0;
        return int.TryParse(principal.FindFirstValue("tenant_id"), out tenant) && tenant > 0
            && int.TryParse(principal.FindFirstValue("user_id"), out user) && user > 0
            && int.TryParse(principal.FindFirstValue("key_owner_id"), out owner) && owner > 0;
    }

    // クライアントが送った X-Forwarded-For は引き継がず、信頼するプロキシの設定を反映した接続元（プロキシがなければ直接の接続元）を 1 つだけ渡す。
    private string? ForwardedClientIp(HttpContext context)
    {
        if (!options.ForwardClientIpToMcp || context.Connection.RemoteIpAddress is not { } address)
        {
            return null;
        }

        return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
    }

    private sealed class KeyTransformer(string key, string? clientIp, string? session, string binding, SessionBinding sessions,
        bool convertResponse, JsonElement? requestId, HashSet<string>? listTools) : HttpTransformer
    {
        // 監査用の結果の区分。応答を逐次で流すときは中身を見ないため unverified のまま。
        public string ResultCategory { get; private set; } = "unverified";

        public override async ValueTask TransformRequestAsync(HttpContext context, HttpRequestMessage request,
            string destinationPrefix, CancellationToken cancellationToken)
        {
            await base.TransformRequestAsync(context, request, destinationPrefix, cancellationToken);
            // 公開のパス（McpPath）に関係なく、上流の Pleasanter へは常に /mcp で中継する。
            request.RequestUri = RequestUtilities.MakeDestinationAddress(destinationPrefix, new PathString("/mcp"), context.Request.QueryString);
            foreach (var header in new[] { "Authorization", "Proxy-Authorization", "X-API-Key", "Cookie", "Mcp-Session-Id", "Forwarded",
                         "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto" })
            {
                request.Headers.Remove(header);
            }

            request.Headers.Host = null;
            if (request.Method == HttpMethod.Post)
            {
                request.Headers.Remove("Accept");
                request.Headers.Accept.ParseAdd("application/json, text/event-stream");
            }
            if (convertResponse)
            {
                request.Headers.Remove("Accept-Encoding");
                request.Headers.AcceptEncoding.ParseAdd("identity");
            }
            request.Headers.TryAddWithoutValidation("X-API-Key", key);
            if (clientIp is not null)
            {
                request.Headers.TryAddWithoutValidation("X-Forwarded-For", clientIp);
            }

            if (session is not null)
            {
                request.Headers.TryAddWithoutValidation("Mcp-Session-Id", session);
            }
        }

        public override async ValueTask<bool> TransformResponseAsync(HttpContext context, HttpResponseMessage? response,
            CancellationToken cancellationToken)
        {
            string? json = null;
            var sse = convertResponse && string.Equals(response?.Content.Headers.ContentType?.MediaType,
                "text/event-stream", StringComparison.OrdinalIgnoreCase);
            if (sse && requestId.HasValue)
            {
                using var stream = await response!.Content.ReadAsStreamAsync(cancellationToken);
                json = await McpJsonResponse.FindAsync(stream, requestId.Value, cancellationToken);
                if (json is null)
                {
                    context.Response.StatusCode = StatusCodes.Status502BadGateway;
                    context.Response.ContentLength = 0;
                    return false;
                }
            }

            if (listTools is not null && response is not null && requestId is { } listId)
            {
                json = await McpToolPolicy.FilterListAsync(response.Content, json, listId, listTools, cancellationToken);
                if (json is null)
                {
                    context.Response.StatusCode = StatusCodes.Status502BadGateway;
                    context.Response.ContentLength = 0;
                    return false;
                }
            }

            if (json is not null)
            {
                ResultCategory = McpToolCallAudit.Classify(json);
            }

            var result = await base.TransformResponseAsync(context, response, cancellationToken);
            context.Response.Headers.Remove("Set-Cookie");
            context.Response.Headers.Remove("WWW-Authenticate");
            if (response?.Headers.TryGetValues("Mcp-Session-Id", out var ids) == true)
            {
                context.Response.Headers["Mcp-Session-Id"] = sessions.Wrap(ids.First(), binding);
            }

            if (!convertResponse || response?.IsSuccessStatusCode != true && !sse && listTools is null)
            {
                return result;
            }

            if (!requestId.HasValue || json is not null)
            {
                foreach (var header in new[] { "Content-Length", "Content-Encoding", "Content-Range", "Content-Type",
                             "Content-Digest", "Repr-Digest", "Digest", "Content-MD5", "ETag", "Last-Modified" })
                {
                    context.Response.Headers.Remove(header);
                }
                if (!requestId.HasValue)
                {
                    context.Response.StatusCode = response?.IsSuccessStatusCode == true
                        ? StatusCodes.Status202Accepted : context.Response.StatusCode;
                    context.Response.ContentLength = 0;
                }
                else
                {
                    context.Response.ContentType = "application/json; charset=utf-8";
                    context.Response.ContentLength = Encoding.UTF8.GetByteCount(json!);
                    await context.Response.WriteAsync(json!, cancellationToken);
                }
                return false;
            }

            return result;
        }
    }
}
