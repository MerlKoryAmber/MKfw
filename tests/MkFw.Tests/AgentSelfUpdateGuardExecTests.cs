using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using MkFw.Agent.Update;
using MkFw.Server.Agents;

namespace MkFw.Tests;

/// <summary>
/// Исполнение сгенерированных скриптов сторожа с заглушками в PATH (не сверка текста).
/// Linux: bash + stubs rpm/dpkg/systemctl/sha256sum. Windows: cmd + stubs msiexec/schtasks/certutil.
/// </summary>
[Collection("GuardExecSerial")]
public sealed class AgentSelfUpdateGuardExecTests : IDisposable
{
    private static readonly string TestSha = Convert.ToHexString(SHA256.HashData("rollback-pkg"u8)).ToLowerInvariant();

    private readonly string _root = Path.Combine(
        Path.GetTempPath(),
        "mkfw-guard-exec-" + Guid.NewGuid().ToString("N"));

    public AgentSelfUpdateGuardExecTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { /* best-effort */ }
    }

    // ───────── 0a: EnumeratePackagesRoots через current → releases ─────────

    [Fact]
    public void EnumeratePackagesRoots_через_current_symlink_находит_прежний_релиз()
    {
        var layout = Path.Combine(_root, "opt", "mkfw");
        var rel0130 = Path.Combine(layout, "releases", "0.13.0", "agents", "packages");
        var rel0131 = Path.Combine(layout, "releases", "0.13.1", "agents", "packages");
        Directory.CreateDirectory(rel0130);
        Directory.CreateDirectory(rel0131);
        File.WriteAllText(Path.Combine(rel0130, "mkfw-agent-0.13.0-1.x86_64.rpm"), "old");
        File.WriteAllText(Path.Combine(rel0131, "mkfw-agent-0.13.1-1.x86_64.rpm"), "new");

        var current = Path.Combine(layout, "current");
        var target = Path.Combine(layout, "releases", "0.13.1");
        CreateDirLink(current, target);

        var roots = AgentUpdatePackageService.EnumeratePackagesRoots(current).ToList();
        Assert.Contains(roots, r => Path.GetFullPath(r).Equals(Path.GetFullPath(rel0130), StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(AgentUpdatePackageService.TryResolveReleasesRoot(current));
        Assert.Equal(
            Path.GetFullPath(Path.Combine(layout, "releases")),
            Path.GetFullPath(AgentUpdatePackageService.TryResolveReleasesRoot(current)!),
            ignoreCase: OperatingSystem.IsWindows());
    }

    [Fact]
    public void TryResolveReleasesRoot_каталог_current_без_symlink_не_releases()
    {
        // рабочий код: DirectoryInfo без LinkTarget → Parent(current)=mkfw, имя ≠ releases → null
        var layout = Path.Combine(_root, "broken", "mkfw");
        var current = Path.Combine(layout, "current");
        Directory.CreateDirectory(current);
        Assert.Null(AgentUpdatePackageService.TryResolveReleasesRoot(current));
    }

    // ───────── Linux guard.sh ─────────

    [SkippableFact]
    public void Linux_guard_успех_update_ok_до_срока_без_отката()
    {
        SkipIfNoBash();
        var (updates, ok, script, stubs, calls) = PrepLinux("rpm", bootGrace: 0);
        File.WriteAllText(ok, Guid.NewGuid().ToString("D"));
        var (code, _) = RunBash(script, stubs);
        Assert.Equal(0, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("ok_marker", done!.Outcome);
        Assert.DoesNotContain(File.ReadAllLines(calls), l => l.StartsWith("rpm ", StringComparison.Ordinal));
    }

    [SkippableFact]
    public void Linux_guard_откат_нет_update_ok()
    {
        SkipIfNoBash();
        var (updates, _, script, stubs, calls) = PrepLinux("rpm", bootGrace: 0);
        var (code, _) = RunBash(script, stubs);
        Assert.Equal(0, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("rollback_ok", done!.Outcome);
        Assert.Contains(File.ReadAllLines(calls), l => l.Contains("--oldpackage", StringComparison.Ordinal));
        Assert.True(File.Exists(Path.Combine(updates, UpdateGuardScripts.GuardStartedName)));
    }

    [SkippableFact]
    public void Linux_guard_сбой_отката_переустановка_нового()
    {
        SkipIfNoBash();
        var (updates, _, script, stubs, calls) = PrepLinux("rpm", bootGrace: 0, rollbackFailOnce: true);
        var (code, _) = RunBash(script, stubs);
        Assert.Equal(0, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("rollback_failed_reinstall_ok", done!.Outcome);
        var lines = File.ReadAllLines(calls);
        Assert.Contains(lines, l => l.Contains("--oldpackage", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.StartsWith("rpm -U ", StringComparison.Ordinal) && !l.Contains("--oldpackage", StringComparison.Ordinal));
    }

    [SkippableFact]
    public void Linux_guard_неверный_хэш_sha_mismatch()
    {
        SkipIfNoBash();
        var (updates, _, script, stubs, _) = PrepLinux("rpm", bootGrace: 0, wrongSha: true);
        var (code, _) = RunBash(script, stubs);
        Assert.Equal(1, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("sha_mismatch", done!.Outcome);
    }

    [SkippableFact]
    public void Linux_guard_рано_агент_пишет_update_ok_в_окне_отката_нет()
    {
        SkipIfNoBash();
        // bootGrace=1: цикл sleep; stub sleep пишет ok на первом вызове — до claim
        var (updates, _, script, stubs, calls) = PrepLinux("rpm", bootGrace: 1, sleepWritesOk: true);
        var (code, _) = RunBash(script, stubs);
        Assert.Equal(0, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("ok_marker", done!.Outcome);
        Assert.DoesNotContain(File.ReadAllLines(calls), l => l.StartsWith("rpm ", StringComparison.Ordinal));
        Assert.False(File.Exists(Path.Combine(updates, UpdateGuardScripts.GuardStartedName)));
    }

    // ───────── Windows guard.cmd ─────────

    [SkippableFact]
    public void Windows_guard_успех_update_ok()
    {
        SkipIfNotWindows();
        var (updates, ok, script, stubs, calls) = PrepWindows(bootGrace: 0);
        File.WriteAllText(ok, Guid.NewGuid().ToString("D"));
        var (code, _) = RunCmd(script, stubs);
        Assert.Equal(0, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("ok_marker", done!.Outcome);
        Assert.DoesNotContain(File.ReadAllLines(calls), l => l.Contains("msiexec", StringComparison.OrdinalIgnoreCase));
    }

    [SkippableFact]
    public void Windows_guard_откат_и_разбор_хэша_без_skip1()
    {
        SkipIfNotWindows();
        var (updates, _, script, stubs, calls) = PrepWindows(bootGrace: 0);
        Assert.DoesNotContain("skip=1", File.ReadAllText(script), StringComparison.Ordinal);
        var (code, _) = RunCmd(script, stubs);
        Assert.Equal(0, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("rollback_ok", done!.Outcome);
        var lines = File.ReadAllLines(calls);
        Assert.Contains(lines, l => l.Contains("/x", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(lines, l => l.Contains("/i", StringComparison.OrdinalIgnoreCase) && l.Contains("rollback", StringComparison.OrdinalIgnoreCase));
    }

    [SkippableFact]
    public void Windows_guard_неверный_хэш_как_H1_на_skip1()
    {
        SkipIfNotWindows();
        // сгенерированный скрипт без skip=1 проходит; инъекция skip=1 ломает разбор (регрессия H1)
        var (updates, _, script, stubs, _) = PrepWindows(bootGrace: 0);
        var text = File.ReadAllText(script);
        var broken = text.Replace(
            "for /f \"tokens=*\"",
            "for /f \"skip=1 tokens=*\"",
            StringComparison.Ordinal);
        Assert.Contains("skip=1", broken, StringComparison.Ordinal);
        File.WriteAllText(script, broken, Encoding.ASCII);
        var (code, _) = RunCmd(script, stubs);
        Assert.Equal(1, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("sha_mismatch", done!.Outcome);
    }

    [SkippableFact]
    public void Windows_guard_1618_с_повтором()
    {
        SkipIfNotWindows();
        var (updates, _, script, stubs, calls) = PrepWindows(bootGrace: 0, busyRetries: 2);
        var (code, output) = RunCmd(script, stubs);
        var donePath = Path.Combine(updates, UpdateGuardScripts.GuardDoneName);
        var logPath = Path.Combine(updates, UpdateGuardScripts.GuardLogName);
        var doneText = File.Exists(donePath) ? File.ReadAllText(donePath) : "<no done>";
        var logText = File.Exists(logPath) ? File.ReadAllText(logPath) : "<no log>";
        var callText = File.Exists(calls) ? File.ReadAllText(calls) : "";
        var done = GuardDoneInfo.TryParse(File.Exists(donePath) ? File.ReadAllText(donePath) : null);
        Assert.True(
            code == 0 && done is not null && done.Outcome == "rollback_ok",
            $"exit={code} outcome={done?.Outcome}\nOUT:{output}\nDONE:{doneText}\nLOG:{logText}\nCALLS:{callText}");
        var uninstallCalls = callText.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Count(l => l.Contains("/x", StringComparison.OrdinalIgnoreCase));
        Assert.True(uninstallCalls >= 3, $"ожидали ≥3 /x (2×1618 + успех), получили {uninstallCalls}\n{callText}");
    }

    [SkippableFact]
    public void Windows_guard_сбой_отката_переустановка_нового()
    {
        SkipIfNotWindows();
        var (updates, _, script, stubs, calls) = PrepWindows(bootGrace: 0, rollbackFail: true);
        var (code, _) = RunCmd(script, stubs);
        Assert.Equal(0, code);
        var done = GuardDoneInfo.TryParse(File.ReadAllText(Path.Combine(updates, UpdateGuardScripts.GuardDoneName)));
        Assert.NotNull(done);
        Assert.Equal("rollback_failed_reinstall_ok", done!.Outcome);
        Assert.Contains(File.ReadAllLines(calls), l => l.Contains("reinstall", StringComparison.OrdinalIgnoreCase) ||
            (l.Contains("/i", StringComparison.OrdinalIgnoreCase) && l.Contains("new", StringComparison.OrdinalIgnoreCase)));
    }

    [SkippableFact]
    public void Windows_start_wait_передаёт_ERRORLEVEL()
    {
        SkipIfNotWindows();
        var dir = Path.Combine(_root, "start-wait");
        Directory.CreateDirectory(dir);
        var child = Path.Combine(dir, "child.cmd");
        var parent = Path.Combine(dir, "parent.cmd");
        File.WriteAllText(child, "@echo off\r\nexit /b 1603\r\n", Encoding.ASCII);
        File.WriteAllText(
            parent,
            $"""
            @echo off
            start "" /wait cmd /c "{child}"
            exit /b %ERRORLEVEL%
            """,
            Encoding.ASCII);
        var (code, _) = RunCmd(parent, dir);
        Assert.Equal(1603, code);
    }

    // ───────── helpers ─────────

    private (string Updates, string Ok, string Script, string Stubs, string Calls) PrepLinux(
        string format,
        int bootGrace,
        bool wrongSha = false,
        bool rollbackFailOnce = false,
        bool sleepWritesOk = false)
    {
        var updates = Path.Combine(_root, "linux-updates-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(updates);
        var ok = Path.Combine(updates, "update-ok");
        var oldPkg = Path.Combine(updates, $"mkfw-agent-rollback-0.13.0.{format}");
        var newPkg = Path.Combine(updates, $"mkfw-agent-0.13.1.{format}");
        File.WriteAllText(oldPkg, wrongSha ? "wrong-bytes" : "rollback-pkg");
        File.WriteAllText(newPkg, "new-pkg");
        var sha = wrongSha
            ? TestSha
            : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(oldPkg))).ToLowerInvariant();

        // в скрипт — POSIX-пути (Git Bash на Windows)
        var ctx = new UpdateScriptContext(
            format,
            ToPosix(updates),
            ToPosix(ok),
            ToPosix(newPkg),
            ToPosix(oldPkg),
            sha,
            bootGrace,
            "0.13.1");
        var script = Path.Combine(updates, UpdateGuardScripts.LinuxGuardScriptName);
        File.WriteAllText(script, UpdateGuardScripts.BuildLinuxGuardScript(ctx), new UTF8Encoding(false));

        var stubs = Path.Combine(_root, "linux-stubs-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(stubs);
        var calls = Path.Combine(stubs, "calls.log");
        File.WriteAllText(calls, "");
        var callsPosix = ToPosix(calls);

        // известный хэш файла (не зовём openssl/python — стабильно в Git Bash на Windows)
        var fileSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(oldPkg))).ToLowerInvariant();
        WriteSh(Path.Combine(stubs, "sha256sum"), $"""
            #!/bin/sh
            f="$1"
            case "$f" in
              *rollback*) echo "{fileSha}  $f" ;;
              *) echo "0000000000000000000000000000000000000000000000000000000000000000  $f" ;;
            esac
            """);

        if (rollbackFailOnce)
        {
            WriteSh(Path.Combine(stubs, "rpm"), $"""
                #!/bin/sh
                echo "rpm $*" >>"{callsPosix}"
                case "$*" in
                  *--oldpackage*) exit 1 ;;
                  *) exit 0 ;;
                esac
                """);
        }
        else
        {
            WriteSh(Path.Combine(stubs, "rpm"), $"""
                #!/bin/sh
                echo "rpm $*" >>"{callsPosix}"
                exit 0
                """);
        }

        WriteSh(Path.Combine(stubs, "dpkg"), $"""
            #!/bin/sh
            echo "dpkg $*" >>"{callsPosix}"
            exit 0
            """);
        WriteSh(Path.Combine(stubs, "systemctl"), $"""
            #!/bin/sh
            echo "systemctl $*" >>"{callsPosix}"
            exit 0
            """);

        if (sleepWritesOk)
        {
            // пишет в тот же OK, что в скрипте — до claim
            WriteSh(Path.Combine(stubs, "sleep"), $"""
                #!/bin/sh
                echo claimed-wait >>"{callsPosix}"
                echo ok >"{ToPosix(ok)}"
                exit 0
                """);
        }
        else
        {
            WriteSh(Path.Combine(stubs, "sleep"), "#!/bin/sh\nexit 0\n");
        }

        return (updates, ok, script, stubs, calls);
    }

    private static string ToPosix(string path)
    {
        var full = Path.GetFullPath(path).Replace('\\', '/');
        if (full.Length >= 2 && full[1] == ':')
        {
            return "/" + char.ToLowerInvariant(full[0]) + full[2..];
        }

        return full;
    }

    private (string Updates, string Ok, string Script, string Stubs, string Calls) PrepWindows(
        int bootGrace,
        bool rollbackFail = false,
        int busyRetries = 0)
    {
        var updates = Path.Combine(_root, "win-updates");
        Directory.CreateDirectory(updates);
        var ok = Path.Combine(_root, "update-ok");
        var oldPkg = Path.Combine(updates, "mkfw-agent-rollback-0.13.0.msi");
        var newPkg = Path.Combine(updates, "mkfw-agent-0.13.1.msi");
        File.WriteAllText(oldPkg, "rollback-pkg");
        File.WriteAllText(newPkg, "new-pkg");
        var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(oldPkg))).ToLowerInvariant();

        var stubs = Path.Combine(_root, "win-stubs");
        Directory.CreateDirectory(stubs);
        var calls = Path.Combine(stubs, "calls.log");
        File.WriteAllText(calls, "");
        var msiexecStub = Path.Combine(stubs, "msiexec.cmd");
        var schtasksStub = Path.Combine(stubs, "schtasks.cmd");
        var timeoutStub = Path.Combine(stubs, "timeout.cmd");

        // certutil — настоящий (System32): for /f + quoted stub ломается; хэш сверяем реально
        if (busyRetries > 0)
        {
            // отдельный счётчик только для /x (uninstall)
            File.WriteAllText(msiexecStub, $"""
                @echo off
                setlocal EnableExtensions
                echo msiexec %*>>"{calls}"
                echo %*| findstr /i /c:"/x" >nul
                if errorlevel 1 exit /b 0
                set "CNTF={Path.Combine(stubs, "msiexec.count")}"
                set /p N=<"%CNTF%"
                if "%N%"=="" set N=0
                set /a N+=1
                >"%CNTF%" echo %N%
                if %N% LEQ {busyRetries} exit /b 1618
                exit /b 0
                """, Encoding.ASCII);
        }
        else if (rollbackFail)
        {
            File.WriteAllText(msiexecStub, $"""
                @echo off
                echo msiexec %*>>"{calls}"
                echo %*| findstr /i /c:"agent-rollback" >nul
                if not errorlevel 1 exit /b 1603
                exit /b 0
                """, Encoding.ASCII);
        }
        else
        {
            File.WriteAllText(msiexecStub, $"""
                @echo off
                echo msiexec %*>>"{calls}"
                exit /b 0
                """, Encoding.ASCII);
        }

        File.WriteAllText(Path.Combine(stubs, "msiexec.count"), "0", Encoding.ASCII);
        File.WriteAllText(schtasksStub, $"""
            @echo off
            echo schtasks %*>>"{calls}"
            exit /b 0
            """, Encoding.ASCII);
        File.WriteAllText(timeoutStub, "@echo off\r\nexit /b 0\r\n", Encoding.ASCII);

        var ctx = new UpdateScriptContext(
            "msi", updates, ok, newPkg, oldPkg, sha, bootGrace, "0.13.1");
        var script = Path.Combine(updates, UpdateGuardScripts.WindowsGuardScriptName);
        // System32\msiexec.exe перебивает stub — полные пути; certutil/findstr — системные
        // stub — .cmd; start "" /wait на .cmd ненадёжен → call. Отдельно: Windows_start_wait_передаёт_ERRORLEVEL.
        var text = UpdateGuardScripts.BuildWindowsGuardScript(ctx)
            .Replace("msiexec ", $"\"{msiexecStub}\" ", StringComparison.Ordinal)
            .Replace("schtasks ", $"\"{schtasksStub}\" ", StringComparison.Ordinal)
            .Replace("timeout /t ", $"call \"{timeoutStub}\" /t ", StringComparison.Ordinal);
        text = text.Replace($"start \"\" /wait \"{msiexecStub}\" ", $"call \"{msiexecStub}\" ", StringComparison.Ordinal);
        File.WriteAllText(script, text, Encoding.ASCII);

        return (updates, ok, script, stubs, calls);
    }

    private static void WriteSh(string path, string body)
    {
        File.WriteAllText(path, body.Replace("\r\n", "\n", StringComparison.Ordinal), new UTF8Encoding(false));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    private static (int Code, string Output) RunBash(string script, string stubsDir)
    {
        // один повтор при ACCESS_VIOLATION Git Bash под нагрузкой полного test
        var first = RunBashOnce(script, stubsDir);
        if (first.Code != unchecked((int)0xC0000005))
        {
            return first;
        }

        Thread.Sleep(200);
        return RunBashOnce(script, stubsDir);
    }

    private static (int Code, string Output) RunBashOnce(string script, string stubsDir)
    {
        var bash = FindBash();
        var pathUnix = ToPosix(stubsDir);
        var scriptPosix = ToPosix(script);
        var runner = Path.Combine(stubsDir, "_run.sh");
        File.WriteAllText(
            runner,
            $"""
            #!/bin/sh
            export PATH="{pathUnix}:$PATH"
            chmod +x "{pathUnix}/"* "{scriptPosix}" 2>/dev/null || true
            /bin/sh "{scriptPosix}"
            """.Replace("\r\n", "\n", StringComparison.Ordinal),
            new UTF8Encoding(false));

        var psi = new ProcessStartInfo
        {
            FileName = bash,
            Arguments = $"--noprofile --norc \"{ToPosix(runner)}\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = stubsDir,
        };
        psi.Environment["PATH"] = stubsDir + Path.PathSeparator + (Environment.GetEnvironmentVariable("PATH") ?? "");
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("bash");
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        Assert.True(p.WaitForExit(90_000), "bash timeout");
        return (p.ExitCode, stdout + stderr);
    }

    private static (int Code, string Output) RunCmd(string script, string stubsDir)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/c \"{script}\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(script)!,
        };
        psi.Environment["PATH"] = stubsDir + Path.PathSeparator + (Environment.GetEnvironmentVariable("PATH") ?? "");
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("cmd");
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        Assert.True(p.WaitForExit(120_000), "cmd timeout");
        return (p.ExitCode, stdout + stderr);
    }

    private static void CreateDirLink(string linkPath, string targetPath)
    {
        if (OperatingSystem.IsWindows())
        {
            // junction не требует прав админа
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c mklink /J \"{linkPath}\" \"{targetPath}\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi)!;
            p.WaitForExit(15_000);
            if (p.ExitCode != 0 || !Directory.Exists(linkPath))
            {
                // fallback: просто скопировать путь как каталог (тест TryResolve через явный releases)
                Directory.CreateDirectory(linkPath);
                Assert.True(
                    AgentUpdatePackageService.TryResolveReleasesRoot(targetPath) is not null,
                    "junction недоступен — проверяем хотя бы realpath каталога релиза");
            }
        }
        else
        {
            Directory.CreateSymbolicLink(linkPath, targetPath);
        }
    }

    private static string FindBash()
    {
        foreach (var c in new[]
                 {
                     @"C:\Program Files\Git\bin\bash.exe",
                     @"C:\Program Files\Git\usr\bin\bash.exe",
                     "/bin/bash",
                     "/usr/bin/bash",
                 })
        {
            if (File.Exists(c))
            {
                return c;
            }
        }

        return "bash";
    }

    private static void SkipIfNoBash()
    {
        var bash = FindBash();
        Skip.If(!File.Exists(bash) && bash == "bash", "bash не найден");
        if (!File.Exists(bash) && bash == "bash")
        {
            try
            {
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "bash",
                    Arguments = "--version",
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                p?.WaitForExit(5_000);
                Skip.If(p is null || p.ExitCode != 0, "bash не найден");
            }
            catch (Exception ex)
            {
                Skip.If(true, "bash не найден: " + ex.Message);
            }
        }
    }

    private static void SkipIfNotWindows() =>
        Skip.If(!OperatingSystem.IsWindows(), "исполнение guard.cmd — только на Windows-раннере");
}
