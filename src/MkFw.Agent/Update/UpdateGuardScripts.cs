using System.Globalization;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;

namespace MkFw.Agent.Update;

/// <summary>Что нужно скриптам установки/сторожа. Все пути — уже проверенные <see cref="UpdateGuardScripts.IsSafePath"/>.</summary>
public sealed record UpdateScriptContext(
    string Format,
    string UpdatesDir,
    string OkMarkerPath,
    string NewPackagePath,
    string? RollbackPackagePath);

/// <summary>
/// Текст скриптов установки и сторожа. Скрипты только ставят/откатывают пакет агента и снимают собственную
/// задачу/таймер — правил файрвола не трогают и не вызывают очистку (жёсткое правило самообновления).
/// Текст ASCII, чтобы не зависеть от кодовой страницы cmd.
/// </summary>
public static class UpdateGuardScripts
{
    public const string WindowsInstallTaskName = "MKFW-Agent-Update";
    public const string WindowsGuardTaskName = "MKFW-Agent-Update-Guard";
    public const string LinuxInstallUnit = "mkfw-agent-update";
    public const string LinuxGuardUnit = "mkfw-agent-update-guard";
    public const string LinuxServiceUnit = "mkfw-agent.service";

    public const string InstallLogName = "install.log";
    public const string InstallExitName = "install.exit";
    public const string GuardLogName = "guard.log";
    public const string GuardDoneName = "guard.done";

    public const string WindowsInstallScriptName = "install.cmd";
    public const string WindowsGuardScriptName = "guard.cmd";
    public const string WindowsInstallTaskXmlName = "install-task.xml";
    public const string WindowsGuardTaskXmlName = "guard-task.xml";
    public const string LinuxInstallScriptName = "install.sh";
    public const string LinuxGuardScriptName = "guard.sh";

    /// <summary>Свойство MSI: удаление при откате не трогает каталог данных агента (см. Package.wxs).</summary>
    public const string KeepDataProperty = "MKFW_KEEP_DATA";

    private static readonly Regex SafePathRegex = new(
        @"^[\p{L}\p{N} _\-.:\\/()]+$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>Путь можно подставлять в cmd/sh-скрипт: без кавычек, %, !, ^, &amp;, |, &lt;, &gt;, $, `, переводов строк.</summary>
    public static bool IsSafePath(string? path) =>
        !string.IsNullOrWhiteSpace(path) && SafePathRegex.IsMatch(path);

    // ───────── Windows ─────────

    public static string BuildWindowsInstallScript(UpdateScriptContext c)
    {
        var exit = Path.Combine(c.UpdatesDir, InstallExitName);
        var log = Path.Combine(c.UpdatesDir, InstallLogName);
        return Crlf(
            "@echo off",
            "rem MK FW agent self-update: install step. Runs as SYSTEM from Task Scheduler, outside the agent service.",
            $"del /q \"{exit}\" 2>nul",
            $"start \"\" /wait msiexec /i \"{c.NewPackagePath}\" /qn /norestart /l*v \"{log}\"",
            $">\"{exit}\" echo %ERRORLEVEL%",
            $"schtasks /Delete /TN \"{WindowsInstallTaskName}\" /F >nul 2>&1",
            "exit /b 0");
    }

    /// <summary>
    /// Сторож: нет отметки update-ok → удалить новый продукт (с MKFW_KEEP_DATA=1) и поставить откатный MSI;
    /// в любом случае снять собственную задачу.
    /// </summary>
    public static string BuildWindowsGuardScript(UpdateScriptContext c)
    {
        if (string.IsNullOrEmpty(c.RollbackPackagePath))
        {
            throw new ArgumentException("Для сторожа нужен откатный пакет.", nameof(c));
        }

        var log = Path.Combine(c.UpdatesDir, GuardLogName);
        var done = Path.Combine(c.UpdatesDir, GuardDoneName);
        var uninstallLog = Path.Combine(c.UpdatesDir, "guard-uninstall.log");
        var rollbackLog = Path.Combine(c.UpdatesDir, "guard-rollback.log");
        return Crlf(
            "@echo off",
            "rem MK FW agent self-update guard: roll back when the new version did not confirm itself.",
            $"if exist \"{c.OkMarkerPath}\" goto cleanup",
            $">>\"{log}\" echo guard: update-ok marker missing, rolling back",
            $"start \"\" /wait msiexec /x \"{c.NewPackagePath}\" /qn /norestart {KeepDataProperty}=1 /l*v \"{uninstallLog}\"",
            $">>\"{log}\" echo uninstall exit=%ERRORLEVEL%",
            $"start \"\" /wait msiexec /i \"{c.RollbackPackagePath}\" /qn /norestart /l*v \"{rollbackLog}\"",
            $">>\"{log}\" echo rollback install exit=%ERRORLEVEL%",
            $">\"{done}\" echo rollback_done",
            ":cleanup",
            $"schtasks /Delete /TN \"{WindowsGuardTaskName}\" /F >nul 2>&1",
            "exit /b 0");
    }

    /// <summary>Определение задачи планировщика (UTF-16 при записи). <paramref name="startLocal"/> null — без триггера (запуск только /Run).</summary>
    public static string BuildWindowsTaskXml(string description, string scriptPath, DateTime? startLocal)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<?xml version=\"1.0\" encoding=\"UTF-16\"?>");
        sb.AppendLine("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">");
        sb.AppendLine("  <RegistrationInfo>");
        sb.AppendLine($"    <Description>{SecurityElement.Escape(description)}</Description>");
        sb.AppendLine("  </RegistrationInfo>");
        if (startLocal is { } start)
        {
            sb.AppendLine("  <Triggers>");
            sb.AppendLine("    <TimeTrigger>");
            sb.AppendLine(
                $"      <StartBoundary>{start.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture)}</StartBoundary>");
            sb.AppendLine("      <Enabled>true</Enabled>");
            sb.AppendLine("    </TimeTrigger>");
            sb.AppendLine("  </Triggers>");
        }

        sb.AppendLine("  <Principals>");
        sb.AppendLine("    <Principal id=\"Author\">");
        sb.AppendLine("      <UserId>S-1-5-18</UserId>");
        sb.AppendLine("      <RunLevel>HighestAvailable</RunLevel>");
        sb.AppendLine("    </Principal>");
        sb.AppendLine("  </Principals>");
        sb.AppendLine("  <Settings>");
        sb.AppendLine("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
        sb.AppendLine("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
        sb.AppendLine("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
        sb.AppendLine("    <AllowHardTerminate>true</AllowHardTerminate>");
        sb.AppendLine("    <StartWhenAvailable>true</StartWhenAvailable>");
        sb.AppendLine("    <Enabled>true</Enabled>");
        sb.AppendLine("    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>");
        sb.AppendLine("  </Settings>");
        sb.AppendLine("  <Actions Context=\"Author\">");
        sb.AppendLine("    <Exec>");
        sb.AppendLine($"      <Command>{SecurityElement.Escape(scriptPath)}</Command>");
        sb.AppendLine("    </Exec>");
        sb.AppendLine("  </Actions>");
        sb.AppendLine("</Task>");
        return sb.ToString();
    }

    // ───────── Linux ─────────

    public static string BuildLinuxInstallScript(UpdateScriptContext c)
    {
        var exit = Path.Combine(c.UpdatesDir, InstallExitName);
        var log = Path.Combine(c.UpdatesDir, InstallLogName);
        return Lf(
            "#!/bin/sh",
            "# MK FW agent self-update: install step. Runs in a transient systemd unit, outside the agent cgroup.",
            "set -u",
            $"rm -f '{exit}'",
            $"{LinuxInstallCommand(c.Format, c.NewPackagePath, oldPackage: false)} >'{log}' 2>&1",
            "RC=$?",
            $"echo \"$RC\" >'{exit}'",
            "exit \"$RC\"");
    }

    /// <summary>Сторож: нет update-ok → rpm -U --oldpackage / dpkg -i откатного пакета, перезапуск службы.</summary>
    public static string BuildLinuxGuardScript(UpdateScriptContext c)
    {
        if (string.IsNullOrEmpty(c.RollbackPackagePath))
        {
            throw new ArgumentException("Для сторожа нужен откатный пакет.", nameof(c));
        }

        var log = Path.Combine(c.UpdatesDir, GuardLogName);
        var done = Path.Combine(c.UpdatesDir, GuardDoneName);
        return Lf(
            "#!/bin/sh",
            "# MK FW agent self-update guard: roll back when the new version did not confirm itself.",
            "set -u",
            $"if [ -e '{c.OkMarkerPath}' ]; then exit 0; fi",
            $"echo 'guard: update-ok marker missing, rolling back' >>'{log}'",
            $"{LinuxInstallCommand(c.Format, c.RollbackPackagePath, oldPackage: true)} >>'{log}' 2>&1",
            "RC=$?",
            $"echo \"rollback_exit=$RC\" >'{done}'",
            $"systemctl restart {LinuxServiceUnit} >>'{log}' 2>&1 || true",
            "exit 0");
    }

    /// <summary>Аргументы systemd-run для установки (одна установка, вне cgroup агента).</summary>
    public static string[] LinuxInstallRunArguments(string scriptPath) =>
    [
        $"--unit={LinuxInstallUnit}",
        "--collect",
        "--description=MK FW agent self-update install",
        "/bin/sh",
        scriptPath,
    ];

    /// <summary>Аргументы systemd-run для сторожа: таймер на N минут.</summary>
    public static string[] LinuxGuardRunArguments(string scriptPath, int guardMinutes) =>
    [
        $"--on-active={guardMinutes.ToString(CultureInfo.InvariantCulture)}min",
        $"--unit={LinuxGuardUnit}",
        "--collect",
        "--description=MK FW agent self-update guard",
        "/bin/sh",
        scriptPath,
    ];

    private static string LinuxInstallCommand(string format, string package, bool oldPackage) => format switch
    {
        "rpm" => oldPackage ? $"rpm -U --oldpackage '{package}'" : $"rpm -U '{package}'",
        "deb" => $"DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold '{package}'",
        _ => throw new ArgumentException($"Формат {format} не для Linux.", nameof(format)),
    };

    private static string Crlf(params string[] lines) => string.Join("\r\n", lines) + "\r\n";

    private static string Lf(params string[] lines) => string.Join("\n", lines) + "\n";
}
