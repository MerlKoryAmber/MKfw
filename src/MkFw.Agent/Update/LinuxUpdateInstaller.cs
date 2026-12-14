using System.Text;

namespace MkFw.Agent.Update;

/// <summary>
/// Linux: установка — транзиентный <c>systemd-run</c>; сторож — постоянные unit+timer в
/// <c>/etc/systemd/system</c> (переживают перезагрузку), снимаются после итога. Правил файрвола не трогает.
/// </summary>
public sealed class LinuxUpdateInstaller(CommandRunner? runner = null) : IUpdateInstaller
{
    private static readonly TimeSpan SystemdTimeout = TimeSpan.FromSeconds(30);

    private readonly CommandRunner _run = runner ?? UpdateCommands.Default;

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

        var scriptPath = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.LinuxGuardScriptName);
        await WriteScriptAsync(scriptPath, UpdateGuardScripts.BuildLinuxGuardScript(ToContext(plan)), ct)
            .ConfigureAwait(false);

        // остатки прошлой попытки
        await DisarmGuardAsync(ct).ConfigureAwait(false);

        try
        {
            await File.WriteAllTextAsync(
                    UpdateGuardScripts.LinuxGuardUnitPath,
                    UpdateGuardScripts.BuildLinuxGuardServiceUnit(scriptPath),
                    new UTF8Encoding(false),
                    ct)
                .ConfigureAwait(false);
            await File.WriteAllTextAsync(
                    UpdateGuardScripts.LinuxGuardTimerPath,
                    UpdateGuardScripts.BuildLinuxGuardTimerUnit(plan.GuardMinutes, plan.BootGraceMinutes),
                    new UTF8Encoding(false),
                    ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return UpdateStepResult.Fail("Не удалось записать unit сторожа: " + Trunc(ex.Message, 200));
        }

        var (reloadCode, reloadOut, reloadErr) = await _run(
                "systemctl",
                ["daemon-reload"],
                SystemdTimeout,
                ct)
            .ConfigureAwait(false);
        if (reloadCode != 0)
        {
            return UpdateStepResult.Fail($"systemctl daemon-reload: код {reloadCode}. {Tail(reloadOut, reloadErr)}");
        }

        var (code, stdout, stderr) = await _run(
                "systemctl",
                ["enable", "--now", UpdateGuardScripts.LinuxGuardUnit + ".timer"],
                SystemdTimeout,
                ct)
            .ConfigureAwait(false);
        return code == 0
            ? UpdateStepResult.Success
            : UpdateStepResult.Fail($"systemctl enable --now timer: код {code}. {Tail(stdout, stderr)}");
    }

    public async Task<UpdateStepResult> StartInstallAsync(UpdateInstallPlan plan, CancellationToken ct)
    {
        var scriptPath = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.LinuxInstallScriptName);
        await WriteScriptAsync(scriptPath, UpdateGuardScripts.BuildLinuxInstallScript(ToContext(plan)), ct)
            .ConfigureAwait(false);

        var (code, stdout, stderr) = await _run(
                "systemd-run",
                UpdateGuardScripts.LinuxInstallRunArguments(scriptPath),
                SystemdTimeout,
                ct)
            .ConfigureAwait(false);
        return code == 0
            ? UpdateStepResult.Success
            : UpdateStepResult.Fail($"systemd-run (установка): код {code}. {Tail(stdout, stderr)}");
    }

    public async Task<bool> DisarmGuardAsync(CancellationToken ct)
    {
        // снимаем только .timer — работающий .service (идёт откат) не останавливаем
        await _run("systemctl", ["stop", UpdateGuardScripts.LinuxGuardUnit + ".timer"], SystemdTimeout, ct)
            .ConfigureAwait(false);
        await _run("systemctl", ["disable", UpdateGuardScripts.LinuxGuardUnit + ".timer"], SystemdTimeout, ct)
            .ConfigureAwait(false);

        var (activeCode, _, _) = await _run(
                "systemctl",
                ["is-active", "--quiet", UpdateGuardScripts.LinuxGuardUnit + ".service"],
                SystemdTimeout,
                ct)
            .ConfigureAwait(false);
        if (activeCode == 0)
        {
            // откат идёт — unit-файлы и guard.sh не трогаем (иначе ExecStart на удалённый скрипт);
            // false → ProcessTerminalAsync не чистит updates, повторит disarm на следующем опросе
            return false;
        }

        await _run("systemctl", ["stop", UpdateGuardScripts.LinuxGuardUnit + ".service"], SystemdTimeout, ct)
            .ConfigureAwait(false);
        TryDelete(UpdateGuardScripts.LinuxGuardTimerPath);
        TryDelete(UpdateGuardScripts.LinuxGuardUnitPath);
        await _run("systemctl", ["daemon-reload"], SystemdTimeout, ct).ConfigureAwait(false);

        var (timerCode, _, _) = await _run(
                "systemctl",
                ["is-active", "--quiet", UpdateGuardScripts.LinuxGuardUnit + ".timer"],
                SystemdTimeout,
                ct)
            .ConfigureAwait(false);
        return timerCode != 0;
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // best-effort
        }
    }

    private static async Task WriteScriptAsync(string path, string content, CancellationToken ct)
    {
        await File.WriteAllTextAsync(path, content, new UTF8Encoding(false), ct).ConfigureAwait(false);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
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

    private static string Trunc(string value, int max) =>
        value.Length <= max ? value : value[..max];
}
