using System.Text;

namespace MkFw.Agent.Update;

/// <summary>
/// Linux: установка (<c>rpm -U</c> / <c>dpkg -i</c>) и сторож — транзиентные юниты <c>systemd-run</c>, вне cgroup агента.
/// Сторож — таймер <c>--on-active=Nmin</c>. Правил файрвола не трогает.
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

        var scriptPath = Path.Combine(plan.UpdatesDir, UpdateGuardScripts.LinuxGuardScriptName);
        await WriteScriptAsync(scriptPath, UpdateGuardScripts.BuildLinuxGuardScript(ToContext(plan)), ct)
            .ConfigureAwait(false);

        // остатки прошлой попытки: таймер с тем же именем не даст создать новый
        await DisarmGuardAsync(ct).ConfigureAwait(false);

        var (code, stdout, stderr) = await _run(
                "systemd-run",
                UpdateGuardScripts.LinuxGuardRunArguments(scriptPath, plan.GuardMinutes),
                SystemdTimeout,
                ct)
            .ConfigureAwait(false);
        return code == 0
            ? UpdateStepResult.Success
            : UpdateStepResult.Fail($"systemd-run (сторож): код {code}. {Tail(stdout, stderr)}");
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
        // stop на несуществующем юните даёт код 5 — это «сторожа нет»; проверяем остаток через is-active
        await _run("systemctl", ["stop", UpdateGuardScripts.LinuxGuardUnit + ".timer"], SystemdTimeout, ct)
            .ConfigureAwait(false);
        await _run("systemctl", ["stop", UpdateGuardScripts.LinuxGuardUnit + ".service"], SystemdTimeout, ct)
            .ConfigureAwait(false);
        var (code, _, _) = await _run(
                "systemctl",
                ["is-active", "--quiet", UpdateGuardScripts.LinuxGuardUnit + ".timer"],
                SystemdTimeout,
                ct)
            .ConfigureAwait(false);
        return code != 0; // 0 = таймер всё ещё активен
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
        new(plan.Format, plan.UpdatesDir, plan.OkMarkerPath, plan.NewPackagePath, plan.RollbackPackagePath);

    private static string Tail(string stdout, string stderr)
    {
        var text = (stderr + " " + stdout).Trim();
        return text.Length <= 300 ? text : text[^300..];
    }
}
