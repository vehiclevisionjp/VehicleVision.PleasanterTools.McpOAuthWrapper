
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Mvc.ViewFeatures;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// CSRF の検証に失敗したとき、本文のない 400 ではなく、再接続を促す案内画面を返す（HTTP ステータスは 400 のまま）。
// 同一ホストの Pleasanter のログアウトはラッパーの CSRF 用 Cookie も消すため、ログアウト後の送信で起こる。理由は区別して見せない。
public sealed class AntiforgeryFailureFilter : IAlwaysRunResultFilter
{
    public void OnResultExecuting(ResultExecutingContext context)
    {
        if (context.Result is not AntiforgeryValidationFailedResult)
        {
            return;
        }

        context.HttpContext.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'";
        // 認可の段階で打ち切られるため、コントローラーはまだ作られていない。ビューを直接指定する。
        var services = context.HttpContext.RequestServices;
        context.Result = new ViewResult
        {
            ViewName = "~/Views/Authorization/CsrfFailed.cshtml",
            StatusCode = StatusCodes.Status400BadRequest,
            ViewData = new ViewDataDictionary(new EmptyModelMetadataProvider(), new ModelStateDictionary()),
            TempData = services.GetRequiredService<ITempDataDictionaryFactory>().GetTempData(context.HttpContext)
        };
    }

    public void OnResultExecuted(ResultExecutedContext context)
    {
    }
}
