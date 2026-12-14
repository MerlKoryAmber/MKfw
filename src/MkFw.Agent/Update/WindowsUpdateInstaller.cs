using System.Text;
using System.Text.RegularExpressions;

namespace MkFw.Agent.Update;

/// <summary>
/// Windows: установка и сторож — разовые задачи планировщика от SYSTEM (вне процесса службы).
/// Установка запускается сразу (<c>schtasks /Run</c>), сторож — на now + N минут. Правил файрвола не трогает.
/// </summary>
public sealed class WindowsUpdateInstaller(
    CommandRunner? runner = null,
    Func<DateTime>? localNow = null,
    TimeSpan? runConfirmTimeout = null) : IUpdateInstaller
{
    private static readonly TimeSpan SchtasksTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan DefaultRunConfirmTimeout = TimeSpan.FromSeconds(45);
    private readonly TimeSpan _runConfirmTimeout = runConfirmTimeout ?? DefaultRunConfirmTimeout;
    private static readonly Regex StatusRunning = new(
        @"Status\s*:\s*(Running|Выполняется)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex LastResultOk = new(
        @"Last\s+Result\s*:\s*(0|0x0)\b|Последний\s+результат\s*:\s*0\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private readonly CommandRunner _run = runner ?? UpdateCommands.Default;
    private readonly Func<DateTime> _localNow = localNow ?? (() => DateTime.Now);

    public async Task<UpdateStepResult> ArmGuardAsync(UpdateInstallPlan plan, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(plan.RollbackPackagePath))
        {
            return UpdateStepResult.Fail("Нет откатного пакета для сторожа.");
        }

        if (!UpdateGuardScripts.IsSafeSha256(plan.RollbackSha256))
        {
            return UpdateStepResult.Fail("Нет SHA-256 откатного пакета для сторожа.");
        }

        var ctx = ToContext(plan);
        var scriptPath = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.WindowsGuardScriptName);
        var xmlPath = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.WindowsGuardTaskXmlName);
        var start = _localNow().AddMinutes(plan.GuardMinutes);

        await File.WriteAllTextAsync(scriptPath, UpdateGuardScripts.BuildWindowsGuardScript(ctx), Encoding.ASCII, ct)
            .ConfigureAwait(false);
        await File.WriteAllTextAsync(
                xmlPath,
                UpdateGuardScripts.BuildWindowsTaskXml("MK FW agent update guard", scriptPath, start),
                Encoding.Unicode,
                ct)
            .ConfigureAwait(false);

        return await CreateTaskAsync(UpdateGuardScripts.WindowsGuardTaskName, xmlPath, ct).ConfigureAwait(false);
    }

    public async Task<UpdateStepResult> StartInstallAsync(UpdateInstallPlan plan, CancellationToken ct)
    {
        var ctx = ToContext(plan);
        var scriptPath = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.WindowsInstallScriptName);
        var xmlPath = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.WindowsInstallTaskXmlName);

        await File.WriteAllTextAsync(scriptPath, UpdateGuardScripts.BuildWindowsInstallScript(ctx), Encoding.ASCII, ct)
            .ConfigureAwait(false);
        // без триггера: задача запускается только явным /Run
        await File.WriteAllTextAsync(
                xmlPath,
                UpdateGuardScripts.BuildWindowsTaskXml("MK FW agent update install", scriptPath, startLocal: null),
                Encoding.Unicode,
                ct)
            .ConfigureAwait(false);

        var created = await CreateTaskAsync(UpdateGuardScripts.WindowsInstallTaskName, xmlPath, ct).ConfigureAwait(false);
        if (!created.Ok)
        {
            return created;
        }

        var (code, stdout, stderr) = await _run(
                "schtasks",
                ["/Run", "/TN", UpdateGuardScripts.WindowsInstallTaskName],
                SchtasksTimeout,
                ct)
            .ConfigureAwait(false);

        // /Run код 0 ≠ «установка пошла»: проверяем Status Running / Last Result / install.log / install.exit
        var confirmed = await ConfirmInstallStartedAsync(plan, ct).ConfigureAwait(false);
        if (!confirmed)
        {
            // не оставлять задачу без сторожа — иначе стартует позже сама
            await _run(
                    "schtasks",
                    ["/Delete", "/TN", UpdateGuardScripts.WindowsInstallTaskName, "/F"],
                    SchtasksTimeout,
                    ct)
                .ConfigureAwait(false);
            return UpdateStepResult.Fail(
                code == 0
                    ? "schtasks /Run вернул 0, но установка не подтверждена (нет Running/Last Result/лога/exit)."
                    : $"schtasks /Run: код {code}. {Tail(stdout, stderr)}");
        }

        return UpdateStepResult.Success;
    }

    public async Task<bool> DisarmGuardAsync(CancellationToken ct)
    {
        var (queryCode, queryOut, _) = await _run(
                "schtasks",
                ["/Query", "/TN", UpdateGuardScripts.WindowsGuardTaskName, "/V", "/FO", "LIST"],
                SchtasksTimeout,
                ct)
            .ConfigureAwait(false);
        if (queryCode == 0 && StatusRunning.IsMatch(queryOut))
        {
            // откат идёт — как Linux: не снимать задачу и не чистить updates
            return false;
        }

        var (code, _, _) = await _run(
                "schtasks",
                ["/Delete", "/TN", UpdateGuardScripts.WindowsGuardTaskName, "/F"],
                SchtasksTimeout,
                ct)
            .ConfigureAwait(false);
        if (code == 0)
        {
            return true;
        }

        // задачи уже нет (сторож отработал и снял себя) — тоже «снят»
        var (againCode, _, _) = await _run(
                "schtasks",
                ["/Query", "/TN", UpdateGuardScripts.WindowsGuardTaskName],
                SchtasksTimeout,
                ct)
            .ConfigureAwait(false);
        return againCode != 0;
    }

    /// <summary>
    /// После /Run: задача Running, Last Result 0, либо появился install.log / install.exit.
    /// Процесс msiexec отдельно не ищем (путь/права нестабильны) — только признаки задачи и файлы.
    /// </summary>
    private async Task<bool> ConfirmInstallStartedAsync(UpdateInstallPlan plan, CancellationToken ct)
    {
        var log = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.InstallLogName);
        var exit = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.InstallExitName);
        var deadline = DateTime.UtcNow + _runConfirmTimeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (File.Exists(log) || File.Exists(exit))
            {
                return true;
            }

            var (qCode, qOut, _) = await _run(
                    "schtasks",
                    ["/Query", "/TN", UpdateGuardScripts.WindowsInstallTaskName, "/V", "/FO", "LIST"],
                    SchtasksTimeout,
                    ct)
                .ConfigureAwait(false);
            if (qCode == 0 && (StatusRunning.IsMatch(qOut) || LastResultOk.IsMatch(qOut)))
            {
                return true;
            }

            await Task.Delay(500, ct).ConfigureAwait(false);
        }

        // последнее: лог / exit могли появиться в конце окна
        return File.Exists(log) || File.Exists(exit);
    }

    private async Task<UpdateStepResult> CreateTaskAsync(string taskName, string xmlPath, CancellationToken ct)
    {
        var (code, stdout, stderr) = await _run(
                "schtasks",
                ["/Create", "/TN", taskName, "/XML", xmlPath, "/F"],
                SchtasksTimeout,
                ct)
            .ConfigureAwait(false);
        return code == 0
            ? UpdateStepResult.Success
            : UpdateStepResult.Fail($"schtasks /Create {taskName}: код {code}. {Tail(stdout, stderr)}");
    }

    private static UpdateScriptContext ToContext(UpdateInstallPlan plan) =>
        new(
            plan.Format,
            plan.UpdatesDir,
            plan.OkMarkerPath,
            plan.NewPackagePath,
            plan.RollbackPackagePath,
            plan.RollbackSha256,
            plan.BootGraceMinutes,
            plan.TargetVersion);

    private static string Tail(string stdout, string stderr)
    {
        var text = (stderr + " " + stdout).Trim();
        return text.Length <= 300 ? text : text[^300..];
    }
}
