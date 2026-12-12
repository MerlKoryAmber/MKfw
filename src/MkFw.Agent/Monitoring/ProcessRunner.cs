using System.Diagnostics;
using System.Text;

namespace MkFw.Agent.Monitoring;

/// <summary>Запуск внешних команд чтения: stdout/stderr асинхронно, таймаут через CT, ArgumentList.</summary>
internal static class ProcessRunner
{
    public static (int ExitCode, string Stdout, string Stderr) Run(
        string fileName,
        IEnumerable<string> arguments,
        TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        return RunAsync(fileName, arguments, cts.Token).GetAwaiter().GetResult();
    }

    public static async Task<(int ExitCode, string Stdout, string Stderr)> RunAsync(
        string fileName,
        IEnumerable<string> arguments,
        CancellationToken cancellationToken)
    {
        try
        {
            using var p = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = fileName,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                },
            };
            foreach (var arg in arguments)
            {
                p.StartInfo.ArgumentList.Add(arg);
            }

            var stdout = new StringBuilder();
            var stderr = new StringBuilder();
            var stdoutDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var stderrDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            p.OutputDataReceived += (_, e) =>
            {
                if (e.Data is null) stdoutDone.TrySetResult();
                else stdout.AppendLine(e.Data);
            };
            p.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is null) stderrDone.TrySetResult();
                else stderr.AppendLine(e.Data);
            };

            if (!p.Start())
            {
                return (-1, "", "");
            }

            p.BeginOutputReadLine();
            p.BeginErrorReadLine();

            try
            {
                await p.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                await Task.WhenAll(stdoutDone.Task, stderrDone.Task).WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { p.Kill(entireProcessTree: true); } catch { /* */ }
                try { await p.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
                catch { /* */ }
                return (-1, stdout.ToString(), stderr.ToString());
            }

            return (p.ExitCode, stdout.ToString(), stderr.ToString());
        }
        catch
        {
            return (-1, "", "");
        }
    }
}
