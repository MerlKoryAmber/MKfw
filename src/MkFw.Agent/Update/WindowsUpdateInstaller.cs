using System.Text;

namespace MkFw.Agent.Update;

/// <summary>
/// Windows: установка и сторож — разовые задачи планировщика от SYSTEM (вне процесса службы).
/// Установка запускается сразу (<c>schtasks /Run</c>), сторож — на now + N минут. Правил файрвола не трогает.
/// </summary>
public sealed class WindowsUpdateInstaller(CommandRunner? runner = null, Func<DateTime>? localNow = null) : IUpdateInstaller
{
    private static readonly TimeSpan SchtasksTimeout = TimeSpan.FromSeconds(30);

    private readonly CommandRunner _run = runner ?? UpdateCommands.Default;
    private readonly Func<DateTime> _localNow = localNow ?? (() => DateTime.Now);

    public async Task<UpdateStepResult> ArmGuardAsync(UpdateInstallPlan plan, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(plan.RollbackPackagePath))
        {
            return UpdateStepResult.Fail("Нет откатного пакета для сторожа.");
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
        return code == 0
            ? UpdateStepResult.Success
            : UpdateStepResult.Fail($"schtasks /Run: код {code}. {Tail(stdout, stderr)}");
    }

    public async Task<bool> DisarmGuardAsync(CancellationToken ct)
    {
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
        var (queryCode, _, _) = await _run(
                "schtasks",
                ["/Query", "/TN", UpdateGuardScripts.WindowsGuardTaskName],
                SchtasksTimeout,
                ct)
            .ConfigureAwait(false);
        return queryCode != 0;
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
        new(plan.Format, plan.UpdatesDir, plan.OkMarkerPath, plan.NewPackagePath, plan.RollbackPackagePath);

    private static string Tail(string stdout, string stderr)
    {
        var text = (stderr + " " + stdout).Trim();
        return text.Length <= 300 ? text : text[^300..];
    }
}
