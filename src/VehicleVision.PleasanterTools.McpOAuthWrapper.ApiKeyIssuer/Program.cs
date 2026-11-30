using System.Text;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer.Cli;

// 1 回目の Ctrl+C は、実行中の 1 件を終えて安全な所で止める。2 回目はすぐ終了する（どちらも 130）。
using var cancellation = new CancellationTokenSource();
var interrupts = 0;
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    if (Interlocked.Increment(ref interrupts) == 1)
    {
        Console.Error.WriteLine("[WARN] Interrupted. Stopping at a safe point. Press Ctrl+C again to exit immediately.");
        cancellation.Cancel();
    }
    else
    {
        Environment.Exit(130);
    }
};

var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true };
var stderr = new StreamWriter(Console.OpenStandardError(), new UTF8Encoding(false)) { AutoFlush = true };
var app = new CliApp(new CliEnvironment
{
    Stdout = stdout,
    Stderr = stderr,
    Stdin = Console.In,
    GetVariable = Environment.GetEnvironmentVariable,
    StdoutIsTerminal = !Console.IsOutputRedirected,
    StderrIsTerminal = !Console.IsErrorRedirected
});
return await app.RunAsync(args, cancellation.Token);
