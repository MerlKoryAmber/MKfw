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

    private static UpdateScriptContext Ctx(string format) => new(
        format,
        UpdatesDir: format == "msi" ? @"C:\ProgramData\MKFW\Agent\updates" : "/var/lib/mkfw-agent/updates",
        OkMarkerPath: format == "msi" ? @"C:\ProgramData\MKFW\Agent\update-ok" : "/var/lib/mkfw-agent/update-ok",
        NewPackagePath: format == "msi"
            ? @"C:\ProgramData\MKFW\Agent\updates\mkfw-agent-0.13.1.msi"
            : $"/var/lib/mkfw-agent/updates/mkfw-agent-0.13.1.{format}",
        RollbackPackagePath: format == "msi"
            ? @"C:\ProgramData\MKFW\Agent\updates\mkfw-agent-rollback-0.13.0.msi"
            : $"/var/lib/mkfw-agent/updates/mkfw-agent-rollback-0.13.0.{format}");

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
    public void Windows_сторож_откатывает_и_снимает_свою_задачу()
    {
        var guard = UpdateGuardScripts.BuildWindowsGuardScript(Ctx("msi"));
        Assert.Contains("if exist \"C:\\ProgramData\\MKFW\\Agent\\update-ok\" goto cleanup", guard, StringComparison.Ordinal);
        Assert.Contains("msiexec /x \"C:\\ProgramData\\MKFW\\Agent\\updates\\mkfw-agent-0.13.1.msi\"", guard, StringComparison.Ordinal);
        Assert.Contains("MKFW_KEEP_DATA=1", guard, StringComparison.Ordinal);
        Assert.Contains("msiexec /i \"C:\\ProgramData\\MKFW\\Agent\\updates\\mkfw-agent-rollback-0.13.0.msi\"", guard, StringComparison.Ordinal);
        Assert.Contains($"schtasks /Delete /TN \"{UpdateGuardScripts.WindowsGuardTaskName}\"", guard, StringComparison.Ordinal);
        Assert.Contains(UpdateGuardScripts.GuardDoneName, guard, StringComparison.Ordinal);
        Assert.True(
            guard.IndexOf("msiexec /x", StringComparison.Ordinal) < guard.IndexOf("msiexec /i", StringComparison.Ordinal),
            "сначала удалить новый продукт, потом ставить откатный");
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
        Assert.Contains("if [ -e '/var/lib/mkfw-agent/update-ok' ]; then exit 0; fi", guard, StringComparison.Ordinal);
        Assert.Contains(rollbackCommand + " '/var/lib/mkfw-agent/updates/mkfw-agent-rollback-0.13.0." + format + "'", guard, StringComparison.Ordinal);
        Assert.DoesNotContain($"mkfw-agent-0.13.1.{format}", guard, StringComparison.Ordinal); // откат — только старый пакет
        Assert.Contains("systemctl restart " + UpdateGuardScripts.LinuxServiceUnit, guard, StringComparison.Ordinal);
        Assert.Contains(UpdateGuardScripts.GuardDoneName, guard, StringComparison.Ordinal);
        AssertNoFirewall(guard, "Linux guard " + format);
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
    public void Сторож_без_откатного_пакета_не_строится()
    {
        var noRollback = Ctx("msi") with { RollbackPackagePath = null };
        Assert.Throws<ArgumentException>(() => UpdateGuardScripts.BuildWindowsGuardScript(noRollback));
        Assert.Throws<ArgumentException>(() => UpdateGuardScripts.BuildLinuxGuardScript(Ctx("rpm") with { RollbackPackagePath = null }));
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
                "msi", dir, dir, okPath, Path.Combine(dir, "new.msi"), Path.Combine(dir, "old.msi"), 10);
            var wi = new WindowsUpdateInstaller(runner, () => new DateTime(2026, 12, 14, 12, 0, 0));
            Assert.True((await wi.ArmGuardAsync(win, default)).Ok);
            Assert.True((await wi.StartInstallAsync(win, default)).Ok);
            Assert.True(await wi.DisarmGuardAsync(default));
            Assert.Contains(calls, c => c.StartsWith("schtasks /Create /TN " + UpdateGuardScripts.WindowsGuardTaskName, StringComparison.Ordinal));
            Assert.Contains(calls, c => c.StartsWith("schtasks /Run /TN " + UpdateGuardScripts.WindowsInstallTaskName, StringComparison.Ordinal));
            Assert.Contains(calls, c => c.StartsWith("schtasks /Delete /TN " + UpdateGuardScripts.WindowsGuardTaskName, StringComparison.Ordinal));
            Assert.All(calls, c => Assert.StartsWith("schtasks ", c, StringComparison.Ordinal));
            Assert.True(File.Exists(Path.Combine(dir, UpdateGuardScripts.WindowsGuardScriptName)));

            calls.Clear();
            var lin = new UpdateInstallPlan(
                "rpm", dir, dir, okPath, Path.Combine(dir, "new.rpm"), Path.Combine(dir, "old.rpm"), 10);
            var li = new LinuxUpdateInstaller(runner);
            Assert.True((await li.ArmGuardAsync(lin, default)).Ok);
            Assert.True((await li.StartInstallAsync(lin, default)).Ok);
            Assert.Contains(calls, c => c.StartsWith("systemd-run --on-active=10min --unit=" + UpdateGuardScripts.LinuxGuardUnit, StringComparison.Ordinal));
            Assert.Contains(calls, c => c.StartsWith("systemd-run --unit=" + UpdateGuardScripts.LinuxInstallUnit, StringComparison.Ordinal));
            Assert.All(calls, c => Assert.True(
                c.StartsWith("systemd-run ", StringComparison.Ordinal) || c.StartsWith("systemctl ", StringComparison.Ordinal), c));
            AssertNoFirewall(string.Join('\n', calls), "команды установщиков");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // ───────── 5. Package.wxs: MKFW_KEEP_DATA ─────────

    [Fact]
    public void PackageWxs_каталог_данных_удаляется_только_без_MKFW_KEEP_DATA()
    {
        var path = RepoFile("installer", "windows", "Package.wxs");
        var doc = XDocument.Load(path);
        var all = doc.Descendants().ToList();

        Assert.Contains(all, e => e.Name.LocalName == "Property" && (string?)e.Attribute("Id") == UpdateGuardScripts.KeepDataProperty);
        Assert.Equal("MKFW_KEEP_DATA", UpdateGuardScripts.KeepDataProperty);

        var removeFolders = all.Where(e => e.Name.LocalName == "RemoveFolder").ToList();
        Assert.NotEmpty(removeFolders);
        foreach (var rf in removeFolders.Where(r => (string?)r.Attribute("Id") == "RemoveDataDir"))
        {
            var component = rf.Ancestors().First(a => a.Name.LocalName == "Component");
            Assert.Equal("DataDirCleanup", (string?)component.Attribute("Id"));
            Assert.Equal("NOT MKFW_KEEP_DATA", (string?)component.Attribute("Condition"));
        }

        Assert.Contains(removeFolders, r => (string?)r.Attribute("Id") == "RemoveDataDir");

        // компонент с самим каталогом данных (ключ, сертификат, правила) условия на удаление не несёт
        var dataDir = all.Single(e => e.Name.LocalName == "Component" && (string?)e.Attribute("Id") == "DataDir");
        Assert.DoesNotContain(dataDir.Descendants(), e => e.Name.LocalName == "RemoveFolder" || e.Name.LocalName == "RemoveFile");

        // ни одно действие установщика не сбрасывает правила (описание службы «firewall management agent» — не команда)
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
