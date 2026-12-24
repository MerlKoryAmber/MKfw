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
    string? RollbackPackagePath,
    string? RollbackSha256 = null,
    int BootGraceMinutes = UpdateGuardScripts.DefaultBootGraceMinutes,
    string? TargetVersion = null);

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
    public const string LinuxGuardUnitPath = "/etc/systemd/system/mkfw-agent-update-guard.service";
    public const string LinuxGuardTimerPath = "/etc/systemd/system/mkfw-agent-update-guard.timer";

    public const string InstallLogName = "install.log";
    public const string InstallExitName = "install.exit";
    public const string GuardLogName = "guard.log";
    public const string GuardDoneName = "guard.done";
    public const string GuardStartedName = "guard.started";

    public const string WindowsInstallScriptName = "install.cmd";
    public const string WindowsGuardScriptName = "guard.cmd";
    public const string WindowsInstallTaskXmlName = "install-task.xml";
    public const string WindowsGuardTaskXmlName = "guard-task.xml";
    public const string LinuxInstallScriptName = "install.sh";
    public const string LinuxGuardScriptName = "guard.sh";

    /// <summary>Повторы msiexec при ERROR_INSTALL_ALREADY_RUNNING (1618).</summary>
    public const int MsiexecBusyRetries = 5;

    public const int MsiexecBusyPauseSeconds = 15;

    /// <summary>После StartWhenAvailable / перезагрузки: ещё N минут ждать update-ok, прежде чем откатывать.</summary>
    public const int DefaultBootGraceMinutes = 5;

    /// <summary>Предельное ожидание already_claimed в скрипте (секунды).</summary>
    public const int GuardWaitDoneSeconds = 30 * 60;

    /// <summary>
    /// TimeoutStartSec oneshot: больше ожидания в скрипте, иначе systemd убьёт до outcome_unknown.
    /// </summary>
    public const int GuardServiceTimeoutSeconds = GuardWaitDoneSeconds + 120;

    private static readonly Regex SafePathRegex = new(
        @"^[\p{L}\p{N} _\-.:\\/()]+$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex SafeShaRegex = new(
        "^[0-9a-fA-F]{64}$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>Путь можно подставлять в cmd/sh-скрипт: без кавычек, %, !, ^, &amp;, |, &lt;, &gt;, $, `, переводов строк.</summary>
    public static bool IsSafePath(string? path) =>
        !string.IsNullOrWhiteSpace(path) && SafePathRegex.IsMatch(path);

    public static bool IsSafeSha256(string? sha) =>
        !string.IsNullOrWhiteSpace(sha) && SafeShaRegex.IsMatch(sha);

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
    /// Сторож: сначала ждёт boot-grace (проверяя update-ok без захвата); перед откатом атомарно
    /// <c>guard.started</c>; нет update-ok → /x нового → /i откатного (повтор 1618); сбой /i →
    /// переустановка нового; задачу снимать только при успехе; <c>guard.done</c> с кодами.
    /// </summary>
    public static string BuildWindowsGuardScript(UpdateScriptContext c)
    {
        if (string.IsNullOrEmpty(c.RollbackPackagePath))
        {
            throw new ArgumentException("Для сторожа нужен откатный пакет.", nameof(c));
        }

        if (!IsSafeSha256(c.RollbackSha256))
        {
            throw new ArgumentException("Для сторожа нужен SHA-256 откатного пакета.", nameof(c));
        }

        var log = Path.Combine(c.UpdatesDir, GuardLogName);
        var done = Path.Combine(c.UpdatesDir, GuardDoneName);
        var started = Path.Combine(c.UpdatesDir, GuardStartedName);
        var uninstallLog = Path.Combine(c.UpdatesDir, "guard-uninstall.log");
        var rollbackLog = Path.Combine(c.UpdatesDir, "guard-rollback.log");
        var reinstallLog = Path.Combine(c.UpdatesDir, "guard-reinstall.log");
        var grace = Math.Clamp(c.BootGraceMinutes, 0, 60);
        var sha = c.RollbackSha256!.ToLowerInvariant();
        var waitDoneSec = GuardWaitDoneSeconds;

        return Crlf(
            "@echo off",
            "setlocal EnableExtensions",
            "rem MK FW agent self-update guard: roll back when the new version did not confirm itself.",
            $"set \"OK={c.OkMarkerPath}\"",
            $"set \"STARTED={started}\"",
            $"set \"DONE={done}\"",
            $"set \"LOG={log}\"",
            $"set \"NEW={c.NewPackagePath}\"",
            $"set \"OLD={c.RollbackPackagePath}\"",
            $"set \"EXPECT_SHA={sha}\"",
            "set UNINSTALL_EXIT=",
            "set ROLLBACK_EXIT=",
            "set REINSTALL_EXIT=",
            "set OUTCOME=",
            $"if exist \"%DONE%\" exit /b 0",
            $"if exist \"%OK%\" goto cleanup_ok",
            $"if exist \"%STARTED%\" goto already_claimed",
            $">>\"%LOG%\" echo guard: waiting boot-grace {grace} min for update-ok before claim",
            $"set /a GRACE_LEFT={grace} * 60",
            ":grace_loop",
            $"if exist \"%OK%\" goto cleanup_ok",
            "if %GRACE_LEFT% LEQ 0 goto after_grace",
            "timeout /t 30 /nobreak >nul",
            "set /a GRACE_LEFT-=30",
            "goto grace_loop",
            ":after_grace",
            $"if exist \"%OK%\" goto cleanup_ok",
            $"if exist \"%STARTED%\" goto already_claimed",
            $"(echo claimed)>\"%STARTED%\"",
            $"if exist \"%OK%\" (del /q \"%STARTED%\" 2>nul & goto cleanup_ok)",
            $">>\"%LOG%\" echo guard: claimed, verifying rollback SHA-256",
            "for /f \"tokens=*\" %%H in ('certutil -hashfile \"%OLD%\" SHA256 ^| findstr /r /c:\"^[0-9A-Fa-f][0-9A-Fa-f]*$\"') do set \"GOT_SHA=%%H\"",
            "if /I not \"%GOT_SHA%\"==\"%EXPECT_SHA%\" (",
            $"  >>\"%LOG%\" echo guard: rollback SHA mismatch",
            "  set OUTCOME=sha_mismatch",
            "  goto write_done_keep_task",
            ")",
            $">>\"%LOG%\" echo guard: rolling back (uninstall new, install old)",
            "set TRY=0",
            ":uninstall_retry",
            "set /a TRY+=1",
            $"start \"\" /wait msiexec /x \"%NEW%\" MKFW_ROLLBACK=1 /qn /norestart /l*v \"{uninstallLog}\"",
            "set UNINSTALL_EXIT=%ERRORLEVEL%",
            $">>\"%LOG%\" echo uninstall exit=%UNINSTALL_EXIT% try=%TRY%",
            // goto внутри (...) в cmd ломает разбор — ветвление без скобок
            $"if not %UNINSTALL_EXIT%==1618 goto uninstall_done_retries",
            $"if %TRY% GEQ " + MsiexecBusyRetries + " goto uninstall_done_retries",
            $"timeout /t {MsiexecBusyPauseSeconds} /nobreak >nul",
            "goto uninstall_retry",
            ":uninstall_done_retries",
            "call :is_msi_ok %UNINSTALL_EXIT%",
            "if errorlevel 1 (",
            "  set OUTCOME=uninstall_failed",
            "  goto write_done_keep_task",
            ")",
            "set TRY=0",
            ":rollback_retry",
            "set /a TRY+=1",
            $"start \"\" /wait msiexec /i \"%OLD%\" /qn /norestart /l*v \"{rollbackLog}\"",
            "set ROLLBACK_EXIT=%ERRORLEVEL%",
            $">>\"%LOG%\" echo rollback install exit=%ROLLBACK_EXIT% try=%TRY%",
            $"if not %ROLLBACK_EXIT%==1618 goto rollback_done_retries",
            $"if %TRY% GEQ " + MsiexecBusyRetries + " goto rollback_done_retries",
            $"timeout /t {MsiexecBusyPauseSeconds} /nobreak >nul",
            "goto rollback_retry",
            ":rollback_done_retries",
            "call :is_msi_ok %ROLLBACK_EXIT%",
            "if not errorlevel 1 (",
            "  set OUTCOME=rollback_ok",
            "  goto write_done_cleanup",
            ")",
            $">>\"%LOG%\" echo guard: rollback failed, reinstalling new package",
            "set TRY=0",
            ":reinstall_retry",
            "set /a TRY+=1",
            $"start \"\" /wait msiexec /i \"%NEW%\" /qn /norestart /l*v \"{reinstallLog}\"",
            "set REINSTALL_EXIT=%ERRORLEVEL%",
            $">>\"%LOG%\" echo reinstall exit=%REINSTALL_EXIT% try=%TRY%",
            $"if not %REINSTALL_EXIT%==1618 goto reinstall_done_retries",
            $"if %TRY% GEQ " + MsiexecBusyRetries + " goto reinstall_done_retries",
            $"timeout /t {MsiexecBusyPauseSeconds} /nobreak >nul",
            "goto reinstall_retry",
            ":reinstall_done_retries",
            "call :is_msi_ok %REINSTALL_EXIT%",
            "if not errorlevel 1 (",
            "  set OUTCOME=rollback_failed_reinstall_ok",
            "  goto write_done_cleanup",
            ")",
            "set OUTCOME=rollback_failed_reinstall_failed",
            "goto write_done_keep_task",
            ":write_done_cleanup",
            $"((echo outcome=%OUTCOME%) & (echo uninstall_exit=%UNINSTALL_EXIT%) & (echo rollback_exit=%ROLLBACK_EXIT%) & (echo reinstall_exit=%REINSTALL_EXIT%)) >\"%DONE%\"",
            $"schtasks /Delete /TN \"{WindowsGuardTaskName}\" /F >nul 2>&1",
            "exit /b 0",
            ":write_done_keep_task",
            // DONE первой строкой скрипта → повторный /Run сразу выходит; задачу оставляем только для диагностики
            $">>\"%LOG%\" echo guard: keep task for diagnostics (DONE already written; re-run is no-op)",
            $"((echo outcome=%OUTCOME%) & (echo uninstall_exit=%UNINSTALL_EXIT%) & (echo rollback_exit=%ROLLBACK_EXIT%) & (echo reinstall_exit=%REINSTALL_EXIT%)) >\"%DONE%\"",
            "exit /b 1",
            ":cleanup_ok",
            "set OUTCOME=ok_marker",
            $"((echo outcome=%OUTCOME%) & (echo uninstall_exit=) & (echo rollback_exit=) & (echo reinstall_exit=)) >\"%DONE%\"",
            $"schtasks /Delete /TN \"{WindowsGuardTaskName}\" /F >nul 2>&1",
            "exit /b 0",
            ":already_claimed",
            $">>\"%LOG%\" echo guard: already claimed, waiting for guard.done",
            $"set /a WAIT_LEFT={waitDoneSec}",
            ":wait_done_loop",
            $"if exist \"%DONE%\" exit /b 0",
            $"if exist \"%OK%\" exit /b 0",
            "if %WAIT_LEFT% LEQ 0 (",
            $"  >>\"%LOG%\" echo guard: wait for done timed out",
            "  set OUTCOME=outcome_unknown",
            "  goto write_done_keep_task",
            ")",
            "timeout /t 15 /nobreak >nul",
            "set /a WAIT_LEFT-=15",
            "goto wait_done_loop",
            ":is_msi_ok",
            "if \"%~1\"==\"0\" exit /b 0",
            "if \"%~1\"==\"1641\" exit /b 0",
            "if \"%~1\"==\"3010\" exit /b 0",
            "exit /b 1");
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
        sb.AppendLine("    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>");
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

    /// <summary>
    /// Сторож: сначала boot-grace без захвата; перед откатом атомарно guard.started;
    /// SHA-256, откат; guard.done с кодами; юниты снимает disarm агента.
    /// </summary>
    public static string BuildLinuxGuardScript(UpdateScriptContext c)
    {
        if (string.IsNullOrEmpty(c.RollbackPackagePath))
        {
            throw new ArgumentException("Для сторожа нужен откатный пакет.", nameof(c));
        }

        if (!IsSafeSha256(c.RollbackSha256))
        {
            throw new ArgumentException("Для сторожа нужен SHA-256 откатного пакета.", nameof(c));
        }

        var log = Path.Combine(c.UpdatesDir, GuardLogName);
        var done = Path.Combine(c.UpdatesDir, GuardDoneName);
        var started = Path.Combine(c.UpdatesDir, GuardStartedName);
        var grace = Math.Clamp(c.BootGraceMinutes, 0, 60);
        var sha = c.RollbackSha256!.ToLowerInvariant();
        var rbCmd = LinuxInstallCommand(c.Format, c.RollbackPackagePath, oldPackage: true);
        var newCmd = LinuxInstallCommand(c.Format, c.NewPackagePath, oldPackage: false);
        var waitDone = GuardWaitDoneSeconds;

        return Lf(
            "#!/bin/sh",
            "# MK FW agent self-update guard: roll back when the new version did not confirm itself.",
            "set -u",
            $"OK='{c.OkMarkerPath}'",
            $"STARTED='{started}'",
            $"DONE='{done}'",
            $"LOG='{log}'",
            $"OLD='{c.RollbackPackagePath}'",
            $"EXPECT_SHA='{sha}'",
            "UNINSTALL_EXIT=",
            "ROLLBACK_EXIT=",
            "REINSTALL_EXIT=",
            "OUTCOME=",
            "write_done() {",
            $"  printf 'outcome=%s\\nuninstall_exit=%s\\nrollback_exit=%s\\nreinstall_exit=%s\\n' \"$OUTCOME\" \"$UNINSTALL_EXIT\" \"$ROLLBACK_EXIT\" \"$REINSTALL_EXIT\" >\"$DONE\"",
            "}",
            "if [ -e \"$DONE\" ]; then exit 0; fi",
            "if [ -e \"$OK\" ]; then OUTCOME=ok_marker; write_done; exit 0; fi",
            "if [ -e \"$STARTED\" ]; then",
            "  echo 'guard: already claimed, waiting for guard.done' >>\"$LOG\"",
            $"  WAIT_LEFT={waitDone}",
            "  while [ ! -e \"$DONE\" ] && [ ! -e \"$OK\" ] && [ \"$WAIT_LEFT\" -gt 0 ]; do",
            "    sleep 15",
            "    WAIT_LEFT=$((WAIT_LEFT - 15))",
            "  done",
            "  if [ -e \"$DONE\" ] || [ -e \"$OK\" ]; then exit 0; fi",
            "  echo 'guard: wait for done timed out' >>\"$LOG\"",
            "  OUTCOME=outcome_unknown",
            "  write_done",
            "  exit 1",
            "fi",
            $"echo 'guard: waiting boot-grace {grace} min for update-ok before claim' >>\"$LOG\"",
            $"GRACE_LEFT={grace * 60}",
            "while [ \"$GRACE_LEFT\" -gt 0 ]; do",
            "  if [ -e \"$OK\" ]; then OUTCOME=ok_marker; write_done; exit 0; fi",
            "  sleep 30",
            "  GRACE_LEFT=$((GRACE_LEFT - 30))",
            "done",
            "if [ -e \"$OK\" ]; then OUTCOME=ok_marker; write_done; exit 0; fi",
            "if [ -e \"$STARTED\" ]; then",
            "  echo 'guard: already claimed after grace' >>\"$LOG\"",
            "  exit 0",
            "fi",
            "echo claimed >\"$STARTED\" || exit 1",
            "if [ -e \"$OK\" ]; then rm -f \"$STARTED\"; OUTCOME=ok_marker; write_done; exit 0; fi",
            "echo 'guard: claimed, verifying rollback SHA-256' >>\"$LOG\"",
            "GOT_SHA=$(sha256sum \"$OLD\" | awk '{print $1}')",
            "if [ \"$GOT_SHA\" != \"$EXPECT_SHA\" ]; then",
            "  echo 'guard: rollback SHA mismatch' >>\"$LOG\"",
            "  OUTCOME=sha_mismatch",
            "  write_done",
            "  exit 1",
            "fi",
            "echo 'guard: update-ok marker missing, rolling back' >>\"$LOG\"",
            $"{rbCmd} >>\"$LOG\" 2>&1",
            "ROLLBACK_EXIT=$?",
            "echo \"rollback_exit=$ROLLBACK_EXIT\" >>\"$LOG\"",
            "if [ \"$ROLLBACK_EXIT\" -eq 0 ]; then",
            "  OUTCOME=rollback_ok",
            $"  systemctl restart {LinuxServiceUnit} >>\"$LOG\" 2>&1 || true",
            "  write_done",
            "  exit 0",
            "fi",
            "echo 'guard: rollback failed, reinstalling new package' >>\"$LOG\"",
            $"{newCmd} >>\"$LOG\" 2>&1",
            "REINSTALL_EXIT=$?",
            "echo \"reinstall_exit=$REINSTALL_EXIT\" >>\"$LOG\"",
            "if [ \"$REINSTALL_EXIT\" -eq 0 ]; then",
            "  OUTCOME=rollback_failed_reinstall_ok",
            $"  systemctl restart {LinuxServiceUnit} >>\"$LOG\" 2>&1 || true",
            "  write_done",
            "  exit 0",
            "fi",
            "OUTCOME=rollback_failed_reinstall_failed",
            "echo 'guard: rollback failed; DONE written (re-run is no-op while DONE exists)' >>\"$LOG\"",
            "printf 'outcome=%s\\nuninstall_exit=%s\\nrollback_exit=%s\\nreinstall_exit=%s\\n' \"$OUTCOME\" \"$UNINSTALL_EXIT\" \"$ROLLBACK_EXIT\" \"$REINSTALL_EXIT\" >\"$DONE\"",
            "exit 1");
    }

    /// <summary>Постоянный unit сторожа (переживает перезагрузку); удаляется после итога.</summary>
    public static string BuildLinuxGuardServiceUnit(string scriptPath) => Lf(
        "[Unit]",
        "Description=MK FW agent self-update guard",
        "After=network-online.target",
        "",
        "[Service]",
        "Type=oneshot",
        $"TimeoutStartSec={GuardServiceTimeoutSeconds}",
        $"ExecStart=/bin/sh {scriptPath}",
        "",
        "[Install]",
        "WantedBy=multi-user.target");

    /// <summary>
    /// Таймер сторожа: только OnActiveSec от момента постановки
    /// (без OnBootSec — иначе на хосте с аптаймом &gt; N мин срабатывает сразу при enable --now;
    /// без Persistent — при одном OnActiveSec он не даёт пользы и вводит в заблуждение).
    /// </summary>
    public static string BuildLinuxGuardTimerUnit(int guardMinutes, int bootGraceMinutes)
    {
        _ = bootGraceMinutes; // boot-grace теперь внутри скрипта, не в таймере
        var onActive = Math.Max(1, guardMinutes);
        return Lf(
            "[Unit]",
            "Description=MK FW agent self-update guard timer",
            "",
            "[Timer]",
            $"OnActiveSec={onActive.ToString(CultureInfo.InvariantCulture)}min",
            "AccuracySec=30s",
            "Unit=" + LinuxGuardUnit + ".service",
            "",
            "[Install]",
            "WantedBy=timers.target");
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

    /// <summary>Устаревшие аргументы transient-таймера (тесты совместимости); живой установщик пишет unit-файлы.</summary>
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

/// <summary>Разбор <c>guard.done</c>: outcome и коды шагов отката.</summary>
public sealed record GuardDoneInfo(
    string Outcome,
    int? UninstallExit,
    int? RollbackExit,
    int? ReinstallExit)
{
    public static readonly HashSet<int> MsiexecSuccess = [0, 1641, 3010];

    public bool RollbackSucceeded =>
        string.Equals(Outcome, "rollback_ok", StringComparison.OrdinalIgnoreCase)
        || (RollbackExit is { } rb && MsiexecSuccess.Contains(rb));

    public bool OkMarker => string.Equals(Outcome, "ok_marker", StringComparison.OrdinalIgnoreCase);

    public static GuardDoneInfo? TryParse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string? outcome = null;
        int? uninstall = null, rollback = null, reinstall = null;
        foreach (var raw in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            var eq = line.IndexOf('=');
            if (eq <= 0)
            {
                // старый формат: одна строка rollback_done / rollback_exit=N
                if (line.Equals("rollback_done", StringComparison.OrdinalIgnoreCase))
                {
                    return new GuardDoneInfo("rollback_ok", null, 0, null);
                }

                if (line.StartsWith("rollback_exit=", StringComparison.OrdinalIgnoreCase)
                    && int.TryParse(line["rollback_exit=".Length..], out var legacy))
                {
                    return new GuardDoneInfo(
                        legacy == 0 ? "rollback_ok" : "rollback_failed",
                        null,
                        legacy,
                        null);
                }

                continue;
            }

            var key = line[..eq].Trim();
            var val = line[(eq + 1)..].Trim();
            if (key.Equals("outcome", StringComparison.OrdinalIgnoreCase))
            {
                outcome = val;
            }
            else if (key.Equals("uninstall_exit", StringComparison.OrdinalIgnoreCase)
                     && int.TryParse(val, out var u))
            {
                uninstall = u;
            }
            else if (key.Equals("rollback_exit", StringComparison.OrdinalIgnoreCase)
                     && int.TryParse(val, out var r))
            {
                rollback = r;
            }
            else if (key.Equals("reinstall_exit", StringComparison.OrdinalIgnoreCase)
                     && int.TryParse(val, out var ri))
            {
                reinstall = ri;
            }
        }

        return outcome is null ? null : new GuardDoneInfo(outcome, uninstall, rollback, reinstall);
    }
}
