using System.Text.Json;
using System.Xml.Linq;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;

namespace MkFw.Tests;

/// <summary>Самообновление агента: протокол, версии, скрипты сторожа, условия Package.wxs (ТЗ §7).</summary>
public sealed class AgentSelfUpdateTests
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    // ───────── 1. Протокол ─────────

    [Fact]
    public void Старый_PollRequest_без_PackageFormat_десериализуется()
    {
        const string old = """
            {"agentVersion":"0.12.8","hostname":"h","osVersion":"1","ipAddresses":["10.0.0.5"],"rulesHash":"abc"}
            """;
        var req = JsonSerializer.Deserialize<PollRequest>(old, Json);
        Assert.NotNull(req);
        Assert.Equal("0.12.8", req.AgentVersion);
        Assert.Null(req.PackageFormat);
    }

    [Fact]
    public void Старый_PollResponse_без_AgentUpdate_десериализуется()
    {
        const string old = """
            {"pollIntervalSeconds":60,"jitterPercent":10,"renewCertificate":false,"mode":"MonitorOnly"}
            """;
        var resp = JsonSerializer.Deserialize<PollResponse>(old, Json);
        Assert.NotNull(resp);
        Assert.Equal(60, resp.PollIntervalSeconds);
        Assert.Null(resp.AgentUpdate);
    }

    [Fact]
    public void PollRequest_PackageFormat_camelCase_round_trip()
    {
        var req = new PollRequest
        {
            AgentVersion = "0.13.0",
            Hostname = "h",
            OsVersion = "1",
            IpAddresses = [],
            PackageFormat = "rpm",
        };
        var json = JsonSerializer.Serialize(req, Json);
        Assert.Contains("\"packageFormat\":\"rpm\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("PackageFormat", json, StringComparison.Ordinal);
        Assert.Equal("rpm", JsonSerializer.Deserialize<PollRequest>(json, Json)!.PackageFormat);
    }

    [Fact]
    public void PollResponse_AgentUpdate_camelCase_round_trip_все_поля()
    {
        var id = Guid.NewGuid();
        var resp = new PollResponse
        {
            PollIntervalSeconds = 30,
            JitterPercent = 5,
            RenewCertificate = false,
            Mode = "MonitorOnly",
            AgentUpdate = new AgentUpdateDto
            {
                RequestId = id,
                Version = "0.13.1",
                Format = "deb",
                Sha256 = new string('a', 64),
                Size = 1234,
                Url = "/api/agent/update/0.13.1/deb",
                RollbackVersion = "0.13.0",
                RollbackSha256 = new string('b', 64),
                RollbackSize = 999,
                RollbackUrl = "/api/agent/update/0.13.0/deb",
                AllowNoRollback = true,
                GuardMinutes = 12,
            },
        };
        var json = JsonSerializer.Serialize(resp, Json);
        foreach (var name in new[]
                 {
                     "agentUpdate", "requestId", "rollbackVersion", "rollbackSha256", "rollbackSize",
                     "rollbackUrl", "allowNoRollback", "guardMinutes", "sha256", "size", "url", "format",
                 })
        {
            Assert.Contains($"\"{name}\":", json, StringComparison.Ordinal);
        }

        var back = JsonSerializer.Deserialize<PollResponse>(json, Json)!.AgentUpdate;
        Assert.NotNull(back);
        Assert.Equal(id, back.RequestId);
        Assert.Equal("0.13.1", back.Version);
        Assert.Equal("deb", back.Format);
        Assert.Equal(1234, back.Size);
        Assert.Equal("0.13.0", back.RollbackVersion);
        Assert.Equal(999, back.RollbackSize);
        Assert.Equal("/api/agent/update/0.13.0/deb", back.RollbackUrl);
        Assert.True(back.AllowNoRollback);
        Assert.Equal(12, back.GuardMinutes);
    }

    [Fact]
    public void Старый_агент_игнорирует_новые_поля_ответа()
    {
        var resp = new PollResponse
        {
            PollIntervalSeconds = 30,
            JitterPercent = 5,
            RenewCertificate = false,
            Mode = "MonitorOnly",
            AgentUpdate = new AgentUpdateDto
            {
                RequestId = Guid.NewGuid(),
                Version = "0.13.1",
                Format = "rpm",
                Sha256 = new string('a', 64),
                Size = 1,
                Url = "/api/agent/update/0.13.1/rpm",
            },
        };
        var legacy = JsonSerializer.Deserialize<LegacyPollResponse>(JsonSerializer.Serialize(resp, Json), Json);
        Assert.NotNull(legacy);
        Assert.Equal(30, legacy.PollIntervalSeconds);
        Assert.Equal("MonitorOnly", legacy.Mode);
    }

    [Fact]
    public void UpdateResultRequest_round_trip_camelCase()
    {
        var id = Guid.NewGuid();
        var json = JsonSerializer.Serialize(
            new UpdateResultRequest
            {
                RequestId = id,
                FromVersion = "0.13.0",
                ToVersion = "0.13.1",
                Status = "RolledBack",
                Reason = "InstallFailed",
                Detail = "tail",
            },
            Json);
        Assert.Contains("\"requestId\":", json, StringComparison.Ordinal);
        Assert.Contains("\"fromVersion\":\"0.13.0\"", json, StringComparison.Ordinal);
        Assert.Contains("\"toVersion\":\"0.13.1\"", json, StringComparison.Ordinal);
        Assert.Contains("\"status\":\"RolledBack\"", json, StringComparison.Ordinal);
        var back = JsonSerializer.Deserialize<UpdateResultRequest>(json, Json)!;
        Assert.Equal(id, back.RequestId);
        Assert.Equal("InstallFailed", back.Reason);
        Assert.Equal("tail", back.Detail);
    }

    // ───────── 7. AgentVersion ─────────

    [Theory]
    [InlineData("0.13.0", true)]
    [InlineData("10.200.3", true)]
    [InlineData(" 1.2.3 ", true)]
    [InlineData("1.2", false)]
    [InlineData("1.2.3.4", false)]
    [InlineData("1.2.3-beta", false)]
    [InlineData("v1.2.3", false)]
    [InlineData("1.2.x", false)]
    [InlineData("../1.2.3", false)]
    [InlineData("1.2.3;rm", false)]
    [InlineData("1.2.3 && calc", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void AgentVersion_IsValid(string? version, bool expected) =>
        Assert.Equal(expected, AgentVersion.IsValid(version));

    [Theory]
    [InlineData("0.13.0", "0.13.0", 0)]
    [InlineData("0.13.1", "0.13.0", 1)]
    [InlineData("0.9.1", "0.13.0", -1)] // по числам, не по строкам
    [InlineData("0.12.8", "0.13.0", -1)]
    [InlineData("1.0.0", "0.99.99", 1)]
    [InlineData("0.13.10", "0.13.9", 1)]
    [InlineData("garbage", "0.0.1", -1)]
    [InlineData("0.0.1", "garbage", 1)]
    [InlineData("garbage", "also-bad", 0)]
    [InlineData(null, "0.0.1", -1)]
    public void AgentVersion_Compare(string? a, string? b, int sign) =>
        Assert.Equal(sign, Math.Sign(AgentVersion.Compare(a, b)));

    [Fact]
    public void AgentVersion_IsLessThan_и_формат_пакета()
    {
        Assert.True(AgentVersion.IsLessThan("0.9.1", "0.13.0"));
        Assert.False(AgentVersion.IsLessThan("0.13.0", "0.13.0"));
        Assert.True(AgentVersion.IsPackageFormat("msi"));
        Assert.True(AgentVersion.IsPackageFormat("rpm"));
        Assert.True(AgentVersion.IsPackageFormat("deb"));
        Assert.False(AgentVersion.IsPackageFormat("exe"));
        Assert.False(AgentVersion.IsPackageFormat("MSI"));
        Assert.False(AgentVersion.IsPackageFormat(null));
        Assert.False(AgentVersion.IsPackageFormat("../msi"));
    }

    // ───────── 4. Скрипты сторожа: откат есть, правил файрвола нет ─────────

    private static readonly string[] ForbiddenFirewallTokens =
        ["firewall", "nft", "ClearAll", "iptables", "netsh", "firewalld", "ufw"];

    private static readonly string TestRollbackSha = new string('a', 64);

    private static UpdateScriptContext Ctx(string format) => new(
        format,
        UpdatesDir: format == "msi" ? @"C:\ProgramData\MKFW\Agent\updates" : "/var/lib/mkfw-agent/updates",
        OkMarkerPath: format == "msi" ? @"C:\ProgramData\MKFW\Agent\update-ok" : "/var/lib/mkfw-agent/update-ok",
        NewPackagePath: format == "msi"
            ? @"C:\ProgramData\MKFW\Agent\updates\mkfw-agent-0.13.1.msi"
            : $"/var/lib/mkfw-agent/updates/mkfw-agent-0.13.1.{format}",
        RollbackPackagePath: format == "msi"
            ? @"C:\ProgramData\MKFW\Agent\updates\mkfw-agent-rollback-0.13.0.msi"
            : $"/var/lib/mkfw-agent/updates/mkfw-agent-rollback-0.13.0.{format}",
        RollbackSha256: TestRollbackSha,
        BootGraceMinutes: UpdateGuardScripts.DefaultBootGraceMinutes);

    private static void AssertNoFirewall(string text, string what)
    {
        foreach (var token in ForbiddenFirewallTokens)
        {
            Assert.False(
                text.Contains(token, StringComparison.OrdinalIgnoreCase),
                $"{what}: содержит запрещённое «{token}»");
        }
    }

    [Fact]
    public void Windows_сторож_ветки_ошибок_в_правильном_порядке()
    {
        var guard = UpdateGuardScripts.BuildWindowsGuardScript(Ctx("msi"));
        Assert.Contains(UpdateGuardScripts.GuardStartedName, guard, StringComparison.Ordinal);
        Assert.Contains("certutil -hashfile", guard, StringComparison.Ordinal);
        Assert.Contains(TestRollbackSha, guard, StringComparison.Ordinal);
        Assert.Contains("msiexec /x \"%NEW%\" MKFW_ROLLBACK=1", guard, StringComparison.Ordinal);
        Assert.Contains("msiexec /i \"%OLD%\"", guard, StringComparison.Ordinal);
        Assert.Contains("msiexec /i \"%NEW%\"", guard, StringComparison.Ordinal); // reinstall on rollback fail
        Assert.Contains("1618", guard, StringComparison.Ordinal);
        Assert.Contains("uninstall_failed", guard, StringComparison.Ordinal);
        Assert.Contains("rollback_ok", guard, StringComparison.Ordinal);
        Assert.Contains("rollback_failed_reinstall_ok", guard, StringComparison.Ordinal);
        Assert.Contains("write_done_cleanup", guard, StringComparison.Ordinal);
        Assert.Contains("write_done_keep_task", guard, StringComparison.Ordinal);
        Assert.DoesNotContain("MKFW_KEEP_DATA", guard, StringComparison.Ordinal);

        Assert.Contains("(echo claimed)>\"%STARTED%\"", guard, StringComparison.Ordinal);
        Assert.DoesNotContain("skip=1", guard, StringComparison.Ordinal);
        Assert.DoesNotContain("retry=manual", guard, StringComparison.Ordinal);
        var wait = guard.IndexOf("waiting boot-grace", StringComparison.Ordinal);
        var claim = guard.IndexOf("(echo claimed)>", StringComparison.Ordinal);
        var sha = guard.IndexOf("certutil -hashfile", StringComparison.Ordinal);
        var uninstall = guard.IndexOf("msiexec /x \"%NEW%\"", StringComparison.Ordinal);
        var rollback = guard.IndexOf("msiexec /i \"%OLD%\"", StringComparison.Ordinal);
        var reinstall = guard.IndexOf("msiexec /i \"%NEW%\"", StringComparison.Ordinal);
        var deleteTask = guard.IndexOf($"schtasks /Delete /TN \"{UpdateGuardScripts.WindowsGuardTaskName}\"", StringComparison.Ordinal);
        Assert.True(wait >= 0 && claim > wait && sha > claim && uninstall > sha && rollback > uninstall && reinstall > rollback,
            $"порядок: wait={wait} claim={claim} sha={sha} /x={uninstall} /i old={rollback} /i new={reinstall}");
        Assert.True(deleteTask > 0, "снятие задачи только в ветках успеха");
        var keepStart = guard.IndexOf(":write_done_keep_task", StringComparison.Ordinal);
        var keepEnd = guard.IndexOf(":cleanup_ok", StringComparison.Ordinal);
        Assert.True(keepStart >= 0 && keepEnd > keepStart);
        Assert.DoesNotContain("schtasks /Delete", guard[keepStart..keepEnd], StringComparison.Ordinal);
        AssertNoFirewall(guard, "Windows guard");
    }

    [Fact]
    public void Windows_установка_ставит_msi_и_снимает_свою_задачу()
    {
        var install = UpdateGuardScripts.BuildWindowsInstallScript(Ctx("msi"));
        Assert.Contains("msiexec /i \"C:\\ProgramData\\MKFW\\Agent\\updates\\mkfw-agent-0.13.1.msi\" /qn /norestart", install, StringComparison.Ordinal);
        Assert.Contains($"schtasks /Delete /TN \"{UpdateGuardScripts.WindowsInstallTaskName}\"", install, StringComparison.Ordinal);
        Assert.DoesNotContain("msiexec /x", install, StringComparison.Ordinal);
        AssertNoFirewall(install, "Windows install");
    }

    [Theory]
    [InlineData("rpm", "rpm -U --oldpackage")]
    [InlineData("deb", "DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold")]
    public void Linux_сторож_откатывает_и_перезапускает_службу(string format, string rollbackCommand)
    {
        var guard = UpdateGuardScripts.BuildLinuxGuardScript(Ctx(format));
        Assert.Contains(UpdateGuardScripts.GuardStartedName, guard, StringComparison.Ordinal);
        Assert.Contains("sha256sum", guard, StringComparison.Ordinal);
        Assert.Contains(rollbackCommand + " '/var/lib/mkfw-agent/updates/mkfw-agent-rollback-0.13.0." + format + "'", guard, StringComparison.Ordinal);
        Assert.Contains($"mkfw-agent-0.13.1.{format}", guard, StringComparison.Ordinal); // reinstall new on fail
        Assert.Contains("systemctl restart " + UpdateGuardScripts.LinuxServiceUnit, guard, StringComparison.Ordinal);
        Assert.Contains(UpdateGuardScripts.GuardDoneName, guard, StringComparison.Ordinal);
        Assert.Contains("rollback_ok", guard, StringComparison.Ordinal);
        AssertNoFirewall(guard, "Linux guard " + format);
    }

    [Fact]
    public void Linux_постоянные_unit_таймер_переживают_перезагрузку()
    {
        var unit = UpdateGuardScripts.BuildLinuxGuardServiceUnit("/var/lib/mkfw-agent/updates/guard.sh");
        Assert.Contains("ExecStart=/bin/sh /var/lib/mkfw-agent/updates/guard.sh", unit, StringComparison.Ordinal);
        var timer = UpdateGuardScripts.BuildLinuxGuardTimerUnit(10, 5);
        Assert.Contains("OnActiveSec=10min", timer, StringComparison.Ordinal);
        Assert.DoesNotContain("OnBootSec", timer, StringComparison.Ordinal);
        Assert.DoesNotContain("Persistent=", timer, StringComparison.Ordinal);
        Assert.Contains($"TimeoutStartSec={UpdateGuardScripts.GuardServiceTimeoutSeconds}", unit, StringComparison.Ordinal);
        Assert.True(
            UpdateGuardScripts.GuardServiceTimeoutSeconds > UpdateGuardScripts.GuardWaitDoneSeconds,
            "TimeoutStartSec должен быть больше ожидания в скрипте");
        Assert.Equal("/etc/systemd/system/mkfw-agent-update-guard.service", UpdateGuardScripts.LinuxGuardUnitPath);
        Assert.Equal("/etc/systemd/system/mkfw-agent-update-guard.timer", UpdateGuardScripts.LinuxGuardTimerPath);
    }

    [Theory]
    [InlineData("rpm", "rpm -U '")]
    [InlineData("deb", "dpkg -i --force-confold '")]
    public void Linux_установка_ставит_новый_пакет(string format, string command)
    {
        var install = UpdateGuardScripts.BuildLinuxInstallScript(Ctx(format));
        Assert.Contains(command + $"/var/lib/mkfw-agent/updates/mkfw-agent-0.13.1.{format}'", install, StringComparison.Ordinal);
        Assert.DoesNotContain("--oldpackage", install, StringComparison.Ordinal);
        AssertNoFirewall(install, "Linux install " + format);
    }

    [Fact]
    public void Linux_юниты_systemd_run_одноразовые_и_таймер_сторожа()
    {
        var guardArgs = UpdateGuardScripts.LinuxGuardRunArguments("/x/guard.sh", 7);
        Assert.Contains("--on-active=7min", guardArgs);
        Assert.Contains("--unit=" + UpdateGuardScripts.LinuxGuardUnit, guardArgs);
        Assert.Contains("--collect", guardArgs); // юнит снимается сам после отработки
        var installArgs = UpdateGuardScripts.LinuxInstallRunArguments("/x/install.sh");
        Assert.Contains("--unit=" + UpdateGuardScripts.LinuxInstallUnit, installArgs);
        Assert.Contains("--collect", installArgs);
        AssertNoFirewall(string.Join(' ', guardArgs.Concat(installArgs)), "systemd-run args");
    }

    [Fact]
    public void Windows_XML_задач_без_файрвола_и_с_SYSTEM()
    {
        var xml = UpdateGuardScripts.BuildWindowsTaskXml(
            "MK FW agent update guard", @"C:\ProgramData\MKFW\Agent\updates\guard.cmd", new DateTime(2026, 12, 14, 12, 0, 0));
        Assert.Contains("S-1-5-18", xml, StringComparison.Ordinal);
        Assert.Contains("<StartBoundary>2026-12-14T12:00:00</StartBoundary>", xml, StringComparison.Ordinal);
        Assert.DoesNotContain("<Triggers>", UpdateGuardScripts.BuildWindowsTaskXml("d", @"C:\x\y.cmd", null), StringComparison.Ordinal);
        AssertNoFirewall(xml, "task xml");
    }

    [Fact]
    public void Сторож_без_откатного_пакета_или_sha_не_строится()
    {
        var noRollback = Ctx("msi") with { RollbackPackagePath = null };
        Assert.Throws<ArgumentException>(() => UpdateGuardScripts.BuildWindowsGuardScript(noRollback));
        Assert.Throws<ArgumentException>(() => UpdateGuardScripts.BuildLinuxGuardScript(Ctx("rpm") with { RollbackPackagePath = null }));
        Assert.Throws<ArgumentException>(() => UpdateGuardScripts.BuildWindowsGuardScript(Ctx("msi") with { RollbackSha256 = null }));
        Assert.Throws<ArgumentException>(() => UpdateGuardScripts.BuildWindowsGuardScript(Ctx("msi") with { RollbackSha256 = "zz" }));
    }

    [Theory]
    [InlineData("C:\\ProgramData\\MKFW\\Agent\\updates", true)]
    [InlineData("/var/lib/mkfw-agent/updates", true)]
    [InlineData("C:\\a\"b", false)]
    [InlineData("C:\\a%PATH%", false)]
    [InlineData("/var/lib/$(id)", false)]
    [InlineData("/var/lib/a;b", false)]
    [InlineData("/var/lib/a`b", false)]
    [InlineData("/var/lib/a\nb", false)]
    [InlineData("", false)]
    public void IsSafePath_отсекает_метасимволы(string path, bool expected) =>
        Assert.Equal(expected, UpdateGuardScripts.IsSafePath(path));

    [Fact]
    public async Task Установщики_запускают_только_планировщик_и_systemd_без_файрвола()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-selfupdate-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var calls = new List<string>();
            CommandRunner runner = (file, args, _, _) =>
            {
                calls.Add(file + " " + string.Join(' ', args));
                return Task.FromResult((0, "", ""));
            };

            var okPath = Path.Combine(dir, "update-ok");
            var win = new UpdateInstallPlan(
                "msi", dir, dir, okPath, Path.Combine(dir, "new.msi"), Path.Combine(dir, "old.msi"), 10,
                TestRollbackSha);
            var wi = new WindowsUpdateInstaller(runner, () => new DateTime(2026, 12, 14, 12, 0, 0));
            Assert.True((await wi.ArmGuardAsync(win, default)).Ok);
            // чтобы ConfirmInstallStarted не ждал 45 с — сразу создаём install.exit (после Arm, до /Run)
            await File.WriteAllTextAsync(Path.Combine(dir, UpdateGuardScripts.InstallExitName), "0");
            Assert.True((await wi.StartInstallAsync(win, default)).Ok);
            Assert.True(await wi.DisarmGuardAsync(default));
            Assert.Contains(calls, c => c.StartsWith("schtasks /Create /TN " + UpdateGuardScripts.WindowsGuardTaskName, StringComparison.Ordinal));
            Assert.Contains(calls, c => c.StartsWith("schtasks /Run /TN " + UpdateGuardScripts.WindowsInstallTaskName, StringComparison.Ordinal));
            Assert.Contains(calls, c => c.StartsWith("schtasks /Delete /TN " + UpdateGuardScripts.WindowsGuardTaskName, StringComparison.Ordinal));
            Assert.All(calls, c => Assert.StartsWith("schtasks ", c, StringComparison.Ordinal));
            Assert.True(File.Exists(Path.Combine(dir, UpdateGuardScripts.WindowsGuardScriptName)));
            var guardText = await File.ReadAllTextAsync(Path.Combine(dir, UpdateGuardScripts.WindowsGuardScriptName));
            Assert.Contains("uninstall_failed", guardText, StringComparison.Ordinal);

            calls.Clear();
            var lin = new UpdateInstallPlan(
                "rpm", dir, dir, okPath, Path.Combine(dir, "new.rpm"), Path.Combine(dir, "old.rpm"), 10,
                TestRollbackSha);
            // ArmGuard пишет в /etc/systemd — подменяем через runner; запись unit упадёт без прав — проверяем Start/Disarm
            // через временные пути невозможно без прав root; проверяем только StartInstall + Disarm (stop timer only)
            Assert.True((await new LinuxUpdateInstaller(runner).StartInstallAsync(lin, default)).Ok);
            Assert.Contains(calls, c => c.StartsWith("systemd-run --unit=" + UpdateGuardScripts.LinuxInstallUnit, StringComparison.Ordinal));

            calls.Clear();
            // Disarm: только .timer, не stop .service если активен
            CommandRunner disarmRunner = (file, args, _, _) =>
            {
                calls.Add(file + " " + string.Join(' ', args));
                // is-active service → active (0); timer → inactive (1)
                if (args.Count >= 2 && args[0] == "is-active" && args[^1].EndsWith(".service", StringComparison.Ordinal))
                {
                    return Task.FromResult((0, "", ""));
                }

                return Task.FromResult((args.Contains("is-active") ? 1 : 0, "", ""));
            };
            // сервис активен — disarm = false (не удалять unit/guard.sh), таймер снят
            Assert.False(await new LinuxUpdateInstaller(disarmRunner).DisarmGuardAsync(default));
            Assert.Contains(calls, c => c.Contains("stop " + UpdateGuardScripts.LinuxGuardUnit + ".timer", StringComparison.Ordinal));
            Assert.DoesNotContain(calls, c => c.Contains("stop " + UpdateGuardScripts.LinuxGuardUnit + ".service", StringComparison.Ordinal)
                                              && !c.Contains("is-active", StringComparison.Ordinal));
            AssertNoFirewall(string.Join('\n', calls), "команды установщиков");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Windows_Disarm_при_Running_не_удаляет_задачу()
    {
        var calls = new List<string>();
        CommandRunner runner = (file, args, _, _) =>
        {
            calls.Add(file + " " + string.Join(' ', args));
            if (args.Contains("/Query") && args.Contains("/V"))
            {
                return Task.FromResult((0, "Status: Running\r\nLast Result: 267009\r\n", ""));
            }

            return Task.FromResult((0, "", ""));
        };

        Assert.False(await new WindowsUpdateInstaller(runner).DisarmGuardAsync(default));
        Assert.Contains(calls, c => c.Contains("/Query", StringComparison.Ordinal));
        Assert.DoesNotContain(calls, c => c.Contains("/Delete", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Windows_StartInstall_без_подтверждения_удаляет_задачу()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-selfupdate-noconfirm-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var calls = new List<string>();
            CommandRunner runner = (file, args, _, _) =>
            {
                calls.Add(file + " " + string.Join(' ', args));
                return Task.FromResult((0, "Status: Ready\r\nLast Result: 267011\r\n", ""));
            };
            var plan = new UpdateInstallPlan(
                "msi", dir, dir, Path.Combine(dir, "update-ok"),
                Path.Combine(dir, "new.msi"), Path.Combine(dir, "old.msi"), 10, TestRollbackSha);
            var wi = new WindowsUpdateInstaller(
                runner,
                () => new DateTime(2026, 12, 14, 12, 0, 0),
                runConfirmTimeout: TimeSpan.FromMilliseconds(200));
            var result = await wi.StartInstallAsync(plan, default);
            Assert.False(result.Ok);
            Assert.Contains(
                calls,
                c => c.StartsWith("schtasks /Delete /TN " + UpdateGuardScripts.WindowsInstallTaskName, StringComparison.Ordinal));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* best-effort */ }
        }
    }

    // ───────── 5. Package.wxs: DATADIR без RemoveFile содержимого ─────────

    [Fact]
    public void PackageWxs_в_DATADIR_нет_RemoveFile_с_удалением_содержимого()
    {
        var path = RepoFile("installer", "windows", "Package.wxs");
        var doc = XDocument.Load(path);
        var all = doc.Descendants().ToList();

        Assert.DoesNotContain(all, e => e.Name.LocalName == "Property" && (string?)e.Attribute("Id") == "MKFW_KEEP_DATA");

        var dataComponents = all
            .Where(e => e.Name.LocalName == "ComponentGroup" && (string?)e.Attribute("Id") == "DataComponents")
            .SelectMany(g => g.Descendants())
            .ToList();
        Assert.DoesNotContain(dataComponents, e => e.Name.LocalName == "RemoveFile");
        // RemoveFolder только пустого каталога — без On="uninstall" удаления файлов
        var removeFolders = dataComponents.Where(e => e.Name.LocalName == "RemoveFolder").ToList();
        Assert.Contains(removeFolders, r => (string?)r.Attribute("Id") == "RemoveDataDir");
        Assert.All(removeFolders, rf => Assert.Null(rf.Attribute("Condition")));

        var dataDir = all.Single(e => e.Name.LocalName == "Component" && (string?)e.Attribute("Id") == "DataDir");
        Assert.DoesNotContain(dataDir.Descendants(), e => e.Name.LocalName == "RemoveFolder" || e.Name.LocalName == "RemoveFile");

        var commands = string.Join(
            '\n',
            all.Where(e => e.Name.LocalName == "CustomAction")
                .SelectMany(e => e.Attributes().Where(a => a.Name.LocalName is "ExeCommand" or "Script" or "Value").Select(a => a.Value)));
        AssertNoFirewall(commands, "Package.wxs CustomAction");
    }

    [Fact]
    public void Linux_preremove_службу_при_обновлении_не_трогает_и_правила_не_снимает()
    {
        var pre = File.ReadAllText(RepoFile("installer", "linux", "scripts", "preremove.sh"));
        var post = File.ReadAllText(RepoFile("installer", "linux", "scripts", "postinstall.sh"));
        // остановка — только в ветке удаления (0|remove|purge)
        var removeBranch = pre.IndexOf("0|remove|purge", StringComparison.Ordinal);
        Assert.True(removeBranch >= 0);
        Assert.True(pre.IndexOf("systemctl stop", StringComparison.Ordinal) > removeBranch);
        Assert.True(pre.IndexOf("systemctl disable", StringComparison.Ordinal) > removeBranch);
        AssertNoFirewall(pre, "preremove.sh");
        AssertNoFirewall(post, "postinstall.sh");
    }

    private static string RepoFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine([dir.FullName, .. parts]);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new FileNotFoundException("Не найден файл репозитория: " + Path.Combine(parts));
    }

    private sealed class LegacyPollResponse
    {
        public int PollIntervalSeconds { get; init; }

        public string Mode { get; init; } = "";
    }
}
