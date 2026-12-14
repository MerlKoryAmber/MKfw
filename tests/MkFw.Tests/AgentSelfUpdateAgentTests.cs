using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using MkFw.Agent;
using MkFw.Agent.Configuration;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;

namespace MkFw.Tests;

/// <summary>Решения агента при самообновлении: Precheck, HandleAsync, Decide, ReconcileAsync (без процессов и сети).</summary>
public sealed class AgentSelfUpdateAgentTests : IDisposable
{
    private const string Server = "https://mkfw.example.local:8444";
    private const string Current = "0.13.0";
    private const string Target = "0.13.1";

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "mkfw-su-agent-" + Guid.NewGuid().ToString("N"));
    private readonly byte[] _newBytes = RandomNumberGenerator.GetBytes(3000);
    private readonly byte[] _oldBytes = RandomNumberGenerator.GetBytes(2000);

    public AgentSelfUpdateAgentTests() => Directory.CreateDirectory(_dataDir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dataDir, recursive: true);
        }
        catch (IOException)
        {
            // best-effort
        }
    }

    // ───────── Precheck ─────────

    [Fact]
    public void Precheck_корректное_поручение_с_откатом()
    {
        var c = AgentUpdater.Precheck(Dto(), Current, "rpm", Server);
        Assert.Null(c.RejectReason);
        Assert.False(c.AlreadyCurrent);
        Assert.True(c.HasRollback);
        Assert.Equal(Current, c.RollbackVersion);
        Assert.Equal(new Uri(Server + "/api/agent/update/" + Target + "/rpm"), c.NewUri);
    }

    [Fact]
    public void Precheck_без_отката_HasRollback_false()
    {
        var c = AgentUpdater.Precheck(Dto(withRollback: false), Current, "rpm", Server);
        Assert.Null(c.RejectReason);
        Assert.False(c.HasRollback);
    }

    [Fact]
    public void Precheck_откатный_пакет_с_плохим_хэшем_считается_отсутствующим()
    {
        var dto = Dto(rollbackSha: "zz");
        var c = AgentUpdater.Precheck(dto, Current, "rpm", Server);
        Assert.Null(c.RejectReason);
        Assert.False(c.HasRollback);
    }

    [Theory]
    [InlineData("1.2")]
    [InlineData("0.13.1; rm -rf /")]
    [InlineData("..\\0.13.1")]
    [InlineData("")]
    public void Precheck_плохая_версия_отклоняется(string version)
    {
        var c = AgentUpdater.Precheck(Dto(version: version), Current, "rpm", Server);
        Assert.Equal(UpdateReason.InvalidRequest, c.RejectReason);
    }

    [Theory]
    [InlineData("exe")]
    [InlineData("MSI")]
    [InlineData("rpm;id")]
    public void Precheck_формат_вне_белого_списка_отклоняется(string format)
    {
        var c = AgentUpdater.Precheck(Dto(format: format), Current, "rpm", Server);
        Assert.Equal(UpdateReason.InvalidRequest, c.RejectReason);
    }

    [Fact]
    public void Precheck_плохие_хэш_и_размер_отклоняются()
    {
        Assert.Equal(UpdateReason.InvalidRequest, AgentUpdater.Precheck(Dto(sha: "abc"), Current, "rpm", Server).RejectReason);
        Assert.Equal(UpdateReason.InvalidRequest, AgentUpdater.Precheck(Dto(size: 0), Current, "rpm", Server).RejectReason);
        Assert.Equal(
            UpdateReason.InvalidRequest,
            AgentUpdater.Precheck(Dto(size: AgentUpdater.MaxPackageBytes + 1), Current, "rpm", Server).RejectReason);
    }

    [Theory]
    [InlineData("https://evil.example.com:8444/api/agent/update/0.13.1/rpm")]
    [InlineData("https://mkfw.example.local:9999/api/agent/update/0.13.1/rpm")]
    [InlineData("http://mkfw.example.local:8444/api/agent/update/0.13.1/rpm")]
    [InlineData("/api/agent/update/0.13.1/rpm?x=1")]
    [InlineData("/api/agent/update/../../etc/passwd")]
    [InlineData("/api/agent/update/0.13.2/rpm")]
    [InlineData("/downloads/agent/mkfw-agent-0.13.1.rpm")]
    [InlineData("file:///etc/passwd")]
    [InlineData("")]
    public void Precheck_адрес_пакета_только_свой_сервер_и_точный_путь(string url)
    {
        var c = AgentUpdater.Precheck(Dto(url: url), Current, "rpm", Server);
        Assert.Equal(UpdateReason.InvalidRequest, c.RejectReason);
    }

    [Theory]
    [InlineData("/api/agent/update/0.13.1/rpm")]
    [InlineData("api/agent/update/0.13.1/rpm")]
    [InlineData("https://mkfw.example.local:8444/api/agent/update/0.13.1/rpm")]
    public void TryResolveDownloadUri_допускает_только_свой_сервер(string url)
    {
        Assert.True(AgentUpdater.TryResolveDownloadUri(Server, url, Target, "rpm", out var uri));
        Assert.Equal("mkfw.example.local", uri.Host);
        Assert.Equal(8444, uri.Port);
        Assert.Equal("/api/agent/update/0.13.1/rpm", uri.AbsolutePath);
    }

    [Theory]
    [InlineData(0, 3)]
    [InlineData(null, 10)]
    [InlineData(10, 10)]
    [InlineData(5000, 120)]
    [InlineData(-4, 3)]
    public void ClampGuardMinutes_держит_диапазон(int? input, int expected) =>
        Assert.Equal(expected, AgentUpdater.ClampGuardMinutes(input));

    [Fact]
    public void Precheck_формат_не_совпадает_с_установкой_FormatMismatch()
    {
        Assert.Equal(UpdateReason.FormatMismatch, AgentUpdater.Precheck(Dto(), Current, "deb", Server).RejectReason);
        Assert.Equal(UpdateReason.FormatMismatch, AgentUpdater.Precheck(Dto(), Current, null, Server).RejectReason);
    }

    [Fact]
    public void Precheck_та_же_версия_уже_актуален_понижение_запрещено()
    {
        var same = AgentUpdater.Precheck(Dto(version: Current), Current, "rpm", Server);
        Assert.True(same.AlreadyCurrent);
        Assert.Null(same.RejectReason);

        var down = AgentUpdater.Precheck(Dto(version: "0.12.9"), Current, "rpm", Server);
        Assert.Equal(UpdateReason.InvalidRequest, down.RejectReason);
    }

    // ───────── HandleAsync: решение до установки ─────────

    [Fact]
    public async Task Нет_пакета_отката_и_нет_AllowNoRollback_NoRollbackPackage_ничего_не_ставится()
    {
        var rig = new Rig(this);
        var dto = Dto(withRollback: false);
        await rig.Updater.HandleAsync(rig.Http, dto, Current, default);

        var state = ReadState();
        Assert.Equal(UpdateStatus.Failed, state.Status);
        Assert.Equal(UpdateReason.NoRollbackPackage, state.Reason);
        Assert.Equal(dto.RequestId, state.RequestId);
        Assert.Empty(rig.Server.Downloads); // даже не скачивали
        Assert.Equal(0, rig.Installer.ArmCalls + rig.Installer.StartCalls);
        var report = Assert.Single(rig.Server.Reports);
        Assert.Equal("Failed", report.Status);
        Assert.Equal(UpdateReason.NoRollbackPackage, report.Reason);
        Assert.True(state.ResultReported);
        Assert.False(File.Exists(AgentPaths.UpdateOkPath(_dataDir)));
    }

    [Fact]
    public async Task AllowNoRollback_без_отката_ставит_без_сторожа()
    {
        var rig = new Rig(this);
        rig.Server.Serve(Target, _newBytes);
        await rig.Updater.HandleAsync(rig.Http, Dto(withRollback: false, allowNoRollback: true), Current, default);

        Assert.Equal(0, rig.Installer.ArmCalls);
        Assert.Equal(1, rig.Installer.StartCalls);
        var state = ReadState();
        Assert.Equal(UpdateStatus.Installing, state.Status);
        Assert.False(state.GuardArmed);
        Assert.Contains(rig.Server.Reports, r => r.Status == "Started");
    }

    [Fact]
    public async Task Хэш_не_совпал_HashMismatch_установка_не_запускается()
    {
        var rig = new Rig(this);
        var wrong = RandomNumberGenerator.GetBytes(_newBytes.Length); // тот же размер, другой хэш
        rig.Server.Serve(Target, wrong);
        rig.Server.Serve(Current, _oldBytes);
        await rig.Updater.HandleAsync(rig.Http, Dto(), Current, default);

        var state = ReadState();
        Assert.Equal(UpdateStatus.Failed, state.Status);
        Assert.Equal(UpdateReason.HashMismatch, state.Reason);
        Assert.Equal(0, rig.Installer.ArmCalls + rig.Installer.StartCalls);
        Assert.Equal("HashMismatch", Assert.Single(rig.Server.Reports).Reason);
        Assert.False(File.Exists(Path.Combine(AgentPaths.UpdatesDir(_dataDir), $"mkfw-agent-{Target}.rpm")));
    }

    [Fact]
    public async Task Размер_не_совпал_HashMismatch()
    {
        var rig = new Rig(this);
        rig.Server.Serve(Target, _newBytes.Take(100).ToArray()); // короче заявленного
        rig.Server.Serve(Current, _oldBytes);
        await rig.Updater.HandleAsync(rig.Http, Dto(), Current, default);
        Assert.Equal(UpdateReason.HashMismatch, ReadState().Reason);
        Assert.Equal(0, rig.Installer.StartCalls);
    }

    [Fact]
    public async Task Хэш_откатного_пакета_не_совпал_обновление_не_стартует()
    {
        var rig = new Rig(this);
        rig.Server.Serve(Target, _newBytes);
        rig.Server.Serve(Current, RandomNumberGenerator.GetBytes(_oldBytes.Length));
        await rig.Updater.HandleAsync(rig.Http, Dto(), Current, default);
        var state = ReadState();
        Assert.Equal(UpdateStatus.Failed, state.Status);
        Assert.Equal(UpdateReason.HashMismatch, state.Reason);
        Assert.Equal(0, rig.Installer.StartCalls);
    }

    [Fact]
    public async Task Мало_места_DiskSpace_без_скачивания()
    {
        var rig = new Rig(this) { FreeBytes = (_newBytes.Length + _oldBytes.Length) * AgentUpdater.DiskSpaceFactor - 1 };
        rig.Server.Serve(Target, _newBytes);
        rig.Server.Serve(Current, _oldBytes);
        await rig.Updater.HandleAsync(rig.Http, Dto(), Current, default);

        Assert.Equal(UpdateReason.DiskSpace, ReadState().Reason);
        Assert.Empty(rig.Server.Downloads);
        Assert.Equal(0, rig.Installer.StartCalls);
    }

    [Fact]
    public async Task Места_ровно_впритык_хватает()
    {
        var rig = new Rig(this) { FreeBytes = (_newBytes.Length + _oldBytes.Length) * AgentUpdater.DiskSpaceFactor };
        rig.Server.Serve(Target, _newBytes);
        rig.Server.Serve(Current, _oldBytes);
        await rig.Updater.HandleAsync(rig.Http, Dto(), Current, default);
        Assert.Equal(UpdateStatus.Installing, ReadState().Status);
    }

    [Fact]
    public async Task Успешная_подготовка_сторож_взводится_до_установки_отчёт_Started()
    {
        var rig = new Rig(this);
        rig.Server.Serve(Target, _newBytes);
        rig.Server.Serve(Current, _oldBytes);
        var dto = Dto();
        await rig.Updater.HandleAsync(rig.Http, dto, Current, default);

        Assert.Equal(new[] { "arm", "start" }, rig.Installer.Order);
        var state = ReadState();
        Assert.Equal(UpdateStatus.Installing, state.Status);
        Assert.True(state.GuardArmed);
        Assert.Equal(10, state.GuardMinutes);
        Assert.Equal(Current, state.FromVersion);
        Assert.Equal(Target, state.ToVersion);
        Assert.Equal(Current, state.RollbackVersion);
        Assert.NotNull(state.GuardDeadlineUtc);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(_newBytes)).ToLowerInvariant(), state.NewPackageSha256);
        Assert.True(File.Exists(state.NewPackagePath));
        Assert.True(File.Exists(state.RollbackPackagePath));
        Assert.StartsWith(AgentPaths.UpdatesDir(_dataDir), state.NewPackagePath, StringComparison.OrdinalIgnoreCase); // не общий temp
        Assert.Equal("Started", Assert.Single(rig.Server.Reports).Status);
    }

    [Fact]
    public async Task Сторож_не_взвёлся_Failed_и_установка_не_стартует()
    {
        var rig = new Rig(this) { ArmResult = UpdateStepResult.Fail("нет systemd") };
        rig.Server.Serve(Target, _newBytes);
        rig.Server.Serve(Current, _oldBytes);
        await rig.Updater.HandleAsync(rig.Http, Dto(), Current, default);

        Assert.Equal(0, rig.Installer.StartCalls);
        var state = ReadState();
        Assert.Equal(UpdateStatus.Failed, state.Status);
        Assert.Equal(UpdateReason.InstallFailed, state.Reason);
    }

    [Fact]
    public async Task Повтор_того_же_RequestId_игнорируется_новый_RequestId_обрабатывается()
    {
        var rig = new Rig(this);
        var first = Dto(withRollback: false);
        await rig.Updater.HandleAsync(rig.Http, first, Current, default);
        Assert.Single(rig.Server.Reports);

        // тот же RequestId (сервер ещё отдаёт поручение в poll) — тишина
        await rig.Updater.HandleAsync(rig.Http, first, Current, default);
        await rig.Updater.HandleAsync(rig.Http, first, Current, default);
        Assert.Single(rig.Server.Reports);
        Assert.Equal(first.RequestId, ReadState().RequestId);

        // новый запрос сервера (после «Повторить»/нового запуска) — обрабатывается
        var second = Dto(withRollback: false);
        await rig.Updater.HandleAsync(rig.Http, second, Current, default);
        Assert.Equal(2, rig.Server.Reports.Count);
        Assert.Equal(second.RequestId, ReadState().RequestId);
    }

    [Fact]
    public async Task Идущее_обновление_не_прерывается_новым_поручением()
    {
        var rig = new Rig(this);
        rig.Server.Serve(Target, _newBytes);
        rig.Server.Serve(Current, _oldBytes);
        var running = Dto();
        await rig.Updater.HandleAsync(rig.Http, running, Current, default);
        Assert.Equal(UpdateStatus.Installing, ReadState().Status);

        await rig.Updater.HandleAsync(rig.Http, Dto(), Current, default);
        Assert.Equal(running.RequestId, ReadState().RequestId);
        Assert.Equal(1, rig.Installer.StartCalls);
    }

    [Fact]
    public async Task Поручение_null_ничего_не_делает()
    {
        var rig = new Rig(this);
        await rig.Updater.HandleAsync(rig.Http, null, Current, default);
        Assert.False(File.Exists(AgentPaths.UpdateStatePath(_dataDir)));
        Assert.Empty(rig.Server.Reports);
    }

    // ───────── Decide ─────────

    private static UpdateState State(string? rollback = Current) => new()
    {
        RequestId = Guid.NewGuid(),
        FromVersion = Current,
        ToVersion = Target,
        Format = "rpm",
        Status = UpdateStatus.Installing,
        StartedAtUtc = T0,
        GuardMinutes = 10,
        GuardDeadlineUtc = T0.AddMinutes(10),
        RollbackVersion = rollback,
    };

    private static readonly DateTimeOffset T0 = new(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Decide_версия_целевая_Succeeded_даже_если_сторож_уже_отметился()
    {
        Assert.Equal(ReconcileAction.Succeeded, AgentUpdater.Decide(State(), Target, T0, guardDone: false, null));
        Assert.Equal(ReconcileAction.Succeeded, AgentUpdater.Decide(State(), Target, T0.AddHours(5), guardDone: true, 0));
    }

    [Fact]
    public void Decide_версия_исходная_и_сторож_отработал_RolledBack()
    {
        Assert.Equal(ReconcileAction.RolledBack, AgentUpdater.Decide(State(), Current, T0.AddMinutes(11), guardDone: true, null));
    }

    [Theory]
    [InlineData(1603)]
    [InlineData(1)]
    [InlineData(1618)]
    public void Decide_версия_исходная_установщик_вернул_ошибку_InstallFailed(int exit)
    {
        Assert.Equal(ReconcileAction.InstallFailed, AgentUpdater.Decide(State(), Current, T0.AddMinutes(1), false, exit));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3010)]
    [InlineData(1641)]
    public void Decide_код_успеха_установщика_но_версия_старая_ждём(int exit)
    {
        Assert.Equal(ReconcileAction.Wait, AgentUpdater.Decide(State(), Current, T0.AddMinutes(1), false, exit));
    }

    [Fact]
    public void Decide_итога_нет_ждём_до_срока_сторожа_плюс_запас_и_boot_grace_потом_сбой()
    {
        var s = State();
        var deadline = AgentUpdater.OutcomeDeadline(s);
        Assert.Equal(ReconcileAction.Wait, AgentUpdater.Decide(s, Current, T0.AddMinutes(3), false, null));
        Assert.Equal(ReconcileAction.Wait, AgentUpdater.Decide(s, Current, deadline, false, null));
        Assert.Equal(
            ReconcileAction.InstallFailed,
            AgentUpdater.Decide(s, Current, deadline + TimeSpan.FromSeconds(1), false, null));
    }

    [Fact]
    public void Decide_ok_marker_при_старой_версии_после_срока_Failed()
    {
        var s = State();
        var info = new GuardDoneInfo("ok_marker", null, null, null);
        Assert.Equal(
            ReconcileAction.Wait,
            AgentUpdater.Decide(s, Current, T0.AddMinutes(1), true, null, info));
        Assert.Equal(
            ReconcileAction.InstallFailed,
            AgentUpdater.Decide(s, Current, AgentUpdater.OutcomeDeadline(s).AddSeconds(1), true, null, info));
    }

    [Fact]
    public void Decide_guard_started_на_новой_версии_после_срока_Failed()
    {
        var s = State();
        var startedAt = T0.AddMinutes(60); // хост включился поздно — исходный дедлайн уже прошёл
        Assert.True(AgentUpdater.OutcomeDeadline(s) < startedAt);
        Assert.Equal(
            ReconcileAction.Wait,
            AgentUpdater.Decide(s, Target, startedAt.AddMinutes(1), false, null, null, guardStarted: true, startedAt));
        Assert.Equal(
            ReconcileAction.InstallFailed,
            AgentUpdater.Decide(
                s, Target, AgentUpdater.OutcomeDeadline(s, startedAt).AddSeconds(1),
                false, null, null, guardStarted: true, startedAt));
    }

    [Fact]
    public void OutcomeDeadline_от_guard_started_а_не_от_исходного_дедлайна()
    {
        var s = State();
        var original = AgentUpdater.OutcomeDeadline(s);
        var startedAt = original.AddHours(2);
        var fromStarted = AgentUpdater.OutcomeDeadline(s, startedAt);
        Assert.Equal(startedAt + AgentUpdater.GuardOutcomeAllowance, fromStarted);
        Assert.True(fromStarted > original);
    }

    [Fact]
    public void TryResolveDownloadUri_относительный_до_Absolute_file_схемы()
    {
        // как на Unix: Absolute от "/api/…" даёт file:///api/… — такой абсолютный отвергаем;
        // относительный с ведущим / — принимаем
        Assert.False(AgentUpdater.TryResolveDownloadUri(
            Server, "file:///api/agent/update/0.13.1/rpm", Target, "rpm", out _));
        Assert.True(AgentUpdater.TryResolveDownloadUri(
            Server, "/api/agent/update/0.13.1/rpm", Target, "rpm", out var rel));
        Assert.Equal(Uri.UriSchemeHttps, rel.Scheme);
    }

    [Fact]
    public void Decide_guard_done_с_кодами_различает_успех_и_сбой_отката()
    {
        Assert.Equal(
            ReconcileAction.RolledBack,
            AgentUpdater.Decide(State(), Current, T0, true, null, new GuardDoneInfo("rollback_ok", 0, 0, null)));
        Assert.Equal(
            ReconcileAction.InstallFailed,
            AgentUpdater.Decide(State(), Current, T0, true, null,
                new GuardDoneInfo("rollback_failed_reinstall_ok", 0, 1603, 0)));
        Assert.Equal(
            ReconcileAction.InstallFailed,
            AgentUpdater.Decide(State(), Current, T0, true, null,
                new GuardDoneInfo("uninstall_failed", 1603, null, null)));
    }

    [Fact]
    public void Decide_guard_started_блокирует_Succeeded_пока_нет_done()
    {
        Assert.Equal(
            ReconcileAction.Wait,
            AgentUpdater.Decide(State(), Target, T0, guardDone: false, null, null, guardStarted: true));
        Assert.Equal(
            ReconcileAction.Succeeded,
            AgentUpdater.Decide(State(), Target, T0, guardDone: true, null,
                new GuardDoneInfo("ok_marker", null, null, null), guardStarted: true));
    }

    [Fact]
    public void Precheck_откатная_версия_не_равна_текущей_считается_отсутствующей()
    {
        var dto = Dto(rollbackVersion: "0.12.9");
        var c = AgentUpdater.Precheck(dto, Current, "rpm", Server);
        Assert.Null(c.RejectReason);
        Assert.False(c.HasRollback);
    }

    [Fact]
    public void Decide_версия_откатного_пакета_считается_старой()
    {
        var s = State(rollback: "0.12.9");
        s.FromVersion = "0.12.9";
        Assert.Equal(ReconcileAction.RolledBack, AgentUpdater.Decide(s, "0.12.9", T0, true, null));
        var s2 = State(rollback: "0.12.9"); // from=0.13.0, откатный пакет другой версии
        Assert.Equal(ReconcileAction.RolledBack, AgentUpdater.Decide(s2, "0.12.9", T0, true, null));
    }

    [Theory]
    [InlineData("0.99.0")]
    [InlineData("garbage")]
    [InlineData("")]
    public void Decide_чужая_версия_VersionMismatch(string current)
    {
        Assert.Equal(ReconcileAction.VersionMismatch, AgentUpdater.Decide(State(), current, T0, true, null));
    }

    // ───────── ReconcileAsync ─────────

    [Fact]
    public async Task Reconcile_успех_отметка_update_ok_до_снятия_сторожа_отчёт_Installed_чистка()
    {
        var rig = new Rig(this);
        var state = SeedInstalling(guardArmed: true);
        var ok = AgentPaths.UpdateOkPath(_dataDir);
        var okAtDisarm = false;
        string? okContent = null;
        rig.Installer.OnDisarm = () =>
        {
            okAtDisarm = File.Exists(ok);
            okContent = okAtDisarm ? File.ReadAllText(ok) : null;
        };

        await rig.Updater.ReconcileAsync(rig.Http, Target, default);

        Assert.True(okAtDisarm, "update-ok должен быть записан до снятия сторожа");
        Assert.Equal(state.RequestId.ToString("D"), okContent);
        Assert.Equal(1, rig.Installer.DisarmCalls);
        var report = Assert.Single(rig.Server.Reports);
        Assert.Equal("Installed", report.Status);
        Assert.Equal(state.RequestId, report.RequestId);
        Assert.Equal(Current, report.FromVersion);
        Assert.Equal(Target, report.ToVersion);
        var after = ReadState();
        Assert.Equal(UpdateStatus.Succeeded, after.Status);
        Assert.True(after.ResultReported);
        Assert.True(after.GuardDisarmed);
        Assert.True(after.CleanedUp);
        Assert.False(Directory.Exists(AgentPaths.UpdatesDir(_dataDir)));
        Assert.False(File.Exists(ok));
    }

    [Fact]
    public async Task Reconcile_сторож_захватил_и_не_закончил_после_срока_не_снимать_и_не_чистить()
    {
        // Аудит р.4 M-1: решение по файлам, не по тексту schtasks (русская Windows). Сторож захватил решение
        // 40 мин назад (срок итога 30 мин прошёл), guard.done нет — возможно, идёт msiexec /x + /i.
        var rig = new Rig(this);
        SeedInstalling(guardArmed: true);
        var dir = AgentPaths.UpdatesDir(_dataDir);
        var started = Path.Combine(dir, UpdateGuardScripts.GuardStartedName);
        File.WriteAllText(started, "claimed");
        File.SetLastWriteTimeUtc(started, DateTime.UtcNow.AddMinutes(-40));
        var guardScript = Path.Combine(dir, "guard.cmd");
        File.WriteAllText(guardScript, "rem guard");

        await rig.Updater.ReconcileAsync(rig.Http, Current, default);

        var report = Assert.Single(rig.Server.Reports);
        Assert.Equal("Failed", report.Status);
        Assert.Equal(0, rig.Installer.DisarmCalls);
        Assert.True(File.Exists(guardScript), "файлы сторожа нельзя удалять, пока он может работать");
        Assert.False(ReadState().CleanedUp);

        // сторож дописал итог — теперь можно снять и почистить; отчёт повторно не шлётся
        File.WriteAllText(Path.Combine(dir, UpdateGuardScripts.GuardDoneName), "outcome=rollback_ok uninstall=0 rollback=0");
        await rig.Updater.ReconcileAsync(rig.Http, Current, default);
        Assert.Equal(1, rig.Installer.DisarmCalls);
        Assert.True(ReadState().CleanedUp);
        Assert.False(Directory.Exists(dir));
        Assert.Single(rig.Server.Reports);
    }

    [Fact]
    public async Task Reconcile_успех_сторож_не_снялся_отметка_остаётся_чистки_нет_и_повтор_доделает()
    {
        var rig = new Rig(this) { DisarmResult = false };
        SeedInstalling(guardArmed: true);
        await rig.Updater.ReconcileAsync(rig.Http, Target, default);

        var ok = AgentPaths.UpdateOkPath(_dataDir);
        Assert.True(File.Exists(ok)); // сторож, если сработает, увидит отметку и откат не сделает
        Assert.True(Directory.Exists(AgentPaths.UpdatesDir(_dataDir)));
        var s1 = ReadState();
        Assert.False(s1.GuardDisarmed);
        Assert.False(s1.CleanedUp);
        Assert.True(s1.ResultReported);

        rig.DisarmResult = true;
        await rig.Updater.ReconcileAsync(rig.Http, Target, default);
        var s2 = ReadState();
        Assert.True(s2.GuardDisarmed);
        Assert.True(s2.CleanedUp);
        Assert.Single(rig.Server.Reports); // отчёт повторно не шлётся
    }

    [Fact]
    public async Task Reconcile_версия_исходная_и_сторож_откатил_RolledBack_с_хвостом_лога()
    {
        var rig = new Rig(this);
        var state = SeedInstalling(guardArmed: true);
        var dir = AgentPaths.UpdatesDir(_dataDir);
        File.WriteAllText(Path.Combine(dir, UpdateGuardScripts.GuardDoneName), "outcome=rollback_ok\nrollback_exit=0\n");
        File.WriteAllText(Path.Combine(dir, UpdateGuardScripts.GuardLogName), "guard: rolling back token=SECRET123 end");

        await rig.Updater.ReconcileAsync(rig.Http, Current, default);

        var report = Assert.Single(rig.Server.Reports);
        Assert.Equal("RolledBack", report.Status);
        Assert.Equal(UpdateReason.NoContact, report.Reason);
        Assert.Equal(state.RequestId, report.RequestId);
        Assert.Contains("возвращена версия", report.Detail ?? "", StringComparison.Ordinal);
        Assert.Contains("---", report.Detail ?? "", StringComparison.Ordinal);
        Assert.Contains("rolling back", report.Detail);
        Assert.DoesNotContain("SECRET123", report.Detail);
        Assert.True((report.Detail ?? "").Length <= 2000);
        Assert.Equal(UpdateStatus.RolledBack, ReadState().Status);
        Assert.False(File.Exists(AgentPaths.UpdateOkPath(_dataDir)));
    }

    [Fact]
    public async Task Скачивание_дольше_опроса_Reconcile_ждёт_Handle_установка_доходит()
    {
        var rig = new Rig(this);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        rig.Server.Serve(Target, _newBytes);
        rig.Server.Serve(Current, _oldBytes);
        rig.Server.DelayBeforeBody = async () =>
        {
            await gate.Task.WaitAsync(TimeSpan.FromSeconds(30));
        };

        var handle = rig.Updater.HandleAsync(rig.Http, Dto(), Current, default);
        await Task.Delay(100);
        Assert.Equal(UpdateStatus.Preparing, ReadState().Status);

        // параллельный Reconcile не рвёт Preparing — ждёт _opLock, затем видит Installing/итог
        var reconcile = rig.Updater.ReconcileAsync(rig.Http, Current, default);
        await Task.Delay(100);
        Assert.Equal(UpdateStatus.Preparing, ReadState().Status);

        gate.SetResult();
        await handle;
        await reconcile;
        Assert.Equal(UpdateStatus.Installing, ReadState().Status);
        Assert.Equal(1, rig.Installer.StartCalls);
        Assert.DoesNotContain(rig.Server.Reports, r => r.Reason == UpdateReason.Interrupted);
    }

    [Fact]
    public async Task Reconcile_версия_исходная_установщик_упал_Failed_InstallFailed()
    {
        var rig = new Rig(this);
        SeedInstalling(guardArmed: false);
        File.WriteAllText(Path.Combine(AgentPaths.UpdatesDir(_dataDir), UpdateGuardScripts.InstallExitName), "1603");

        await rig.Updater.ReconcileAsync(rig.Http, Current, default);

        var report = Assert.Single(rig.Server.Reports);
        Assert.Equal("Failed", report.Status);
        Assert.Equal(UpdateReason.InstallFailed, report.Reason);
        Assert.Equal(0, rig.Installer.DisarmCalls); // сторож не взводился — снимать нечего
        Assert.False(File.Exists(AgentPaths.UpdateOkPath(_dataDir)));
    }

    [Fact]
    public async Task Reconcile_итога_ещё_нет_ждёт_ничего_не_шлёт_и_не_пишет_update_ok()
    {
        var rig = new Rig(this);
        SeedInstalling(guardArmed: true);
        await rig.Updater.ReconcileAsync(rig.Http, Current, default);

        Assert.Empty(rig.Server.Reports);
        Assert.Equal(UpdateStatus.Installing, ReadState().Status);
        Assert.False(File.Exists(AgentPaths.UpdateOkPath(_dataDir)));
        Assert.Equal(0, rig.Installer.DisarmCalls);
    }

    [Fact]
    public async Task Reconcile_чужая_версия_VersionMismatch()
    {
        var rig = new Rig(this);
        SeedInstalling(guardArmed: true);
        await rig.Updater.ReconcileAsync(rig.Http, "0.99.0", default);
        var report = Assert.Single(rig.Server.Reports);
        Assert.Equal("Failed", report.Status);
        Assert.Equal(UpdateReason.VersionMismatch, report.Reason);
    }

    [Fact]
    public async Task Reconcile_подготовка_прервана_рестартом_Failed_Interrupted()
    {
        var rig = new Rig(this);
        var state = SeedInstalling(guardArmed: false);
        state.Status = UpdateStatus.Preparing;
        UpdateStateStore.Write(AgentPaths.UpdateStatePath(_dataDir), state);

        await rig.Updater.ReconcileAsync(rig.Http, Current, default);
        var report = Assert.Single(rig.Server.Reports);
        Assert.Equal("Failed", report.Status);
        Assert.Equal(UpdateReason.Interrupted, report.Reason);
    }

    [Fact]
    public async Task Reconcile_отчёт_не_доставлен_повторяется_при_следующем_опросе()
    {
        var rig = new Rig(this);
        rig.Server.ResultStatus = HttpStatusCode.InternalServerError;
        SeedInstalling(guardArmed: false);
        await rig.Updater.ReconcileAsync(rig.Http, Target, default);
        Assert.False(ReadState().ResultReported);
        Assert.Equal(UpdateStatus.Succeeded, ReadState().Status); // итог в состоянии — отчёт можно повторить

        rig.Server.ResultStatus = HttpStatusCode.OK;
        await rig.Updater.ReconcileAsync(rig.Http, Target, default);
        Assert.True(ReadState().ResultReported);
        Assert.Equal(2, rig.Server.Reports.Count);
        Assert.All(rig.Server.Reports, r => Assert.Equal("Installed", r.Status));
    }

    [Fact]
    public async Task Reconcile_без_состояния_ничего_не_делает()
    {
        var rig = new Rig(this);
        await rig.Updater.ReconcileAsync(rig.Http, Current, default);
        Assert.Empty(rig.Server.Reports);
        Assert.Equal(0, rig.Installer.DisarmCalls);
    }

    [Fact]
    public async Task После_успеха_тот_же_RequestId_повторно_не_ставится()
    {
        var rig = new Rig(this);
        var state = SeedInstalling(guardArmed: false);
        await rig.Updater.ReconcileAsync(rig.Http, Target, default);
        Assert.Single(rig.Server.Reports);

        var dto = Dto(version: Target, requestId: state.RequestId);
        await rig.Updater.HandleAsync(rig.Http, dto, Target, default);
        Assert.Single(rig.Server.Reports);
        Assert.Equal(0, rig.Installer.StartCalls);
    }

    // ───────── helpers ─────────

    private UpdateState ReadState() =>
        UpdateStateStore.Read(AgentPaths.UpdateStatePath(_dataDir)) ?? throw new InvalidOperationException("нет update-state.json");

    private UpdateState SeedInstalling(bool guardArmed)
    {
        var dir = AgentPaths.UpdatesDir(_dataDir);
        Directory.CreateDirectory(dir);
        var state = new UpdateState
        {
            RequestId = Guid.NewGuid(),
            FromVersion = Current,
            ToVersion = Target,
            Format = "rpm",
            Status = UpdateStatus.Installing,
            StartedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-1),
            GuardMinutes = 10,
            GuardDeadlineUtc = DateTimeOffset.UtcNow.AddMinutes(9),
            GuardArmed = guardArmed,
            RollbackVersion = Current,
        };
        UpdateStateStore.Write(AgentPaths.UpdateStatePath(_dataDir), state);
        return state;
    }

    private AgentUpdateDto Dto(
        string? version = null,
        string format = "rpm",
        string? sha = null,
        long? size = null,
        string? url = null,
        bool withRollback = true,
        bool allowNoRollback = false,
        string? rollbackSha = null,
        string? rollbackVersion = null,
        Guid? requestId = null)
    {
        var v = version ?? Target;
        var rbVer = withRollback ? (rollbackVersion ?? Current) : null;
        return new AgentUpdateDto
        {
            RequestId = requestId ?? Guid.NewGuid(),
            Version = v,
            Format = format,
            Sha256 = sha ?? Convert.ToHexString(SHA256.HashData(_newBytes)).ToLowerInvariant(),
            Size = size ?? _newBytes.Length,
            Url = url ?? $"/api/agent/update/{v}/{format}",
            RollbackVersion = rbVer,
            RollbackSha256 = withRollback ? rollbackSha ?? Convert.ToHexString(SHA256.HashData(_oldBytes)).ToLowerInvariant() : null,
            RollbackSize = withRollback ? _oldBytes.Length : null,
            RollbackUrl = withRollback && rbVer is not null ? $"/api/agent/update/{rbVer}/{format}" : null,
            AllowNoRollback = allowNoRollback,
            GuardMinutes = 10,
        };
    }

    private sealed record Report(
        Guid RequestId, string FromVersion, string ToVersion, string Status, string? Reason, string? Detail);

    private sealed class FakeServer : HttpMessageHandler
    {
        private readonly Dictionary<string, byte[]> _packages = new(StringComparer.Ordinal);

        public List<string> Downloads { get; } = [];

        public List<Report> Reports { get; } = [];

        public HttpStatusCode ResultStatus { get; set; } = HttpStatusCode.OK;

        /// <summary>Задержка перед отдачей тела пакета (имитация долгого скачивания).</summary>
        public Func<Task>? DelayBeforeBody { get; set; }

        public void Serve(string version, byte[] bytes) => _packages[$"/api/agent/update/{version}/rpm"] = bytes;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (request.Method == HttpMethod.Post && path == "/api/agent/update-result")
            {
                var body = await request.Content!.ReadFromJsonAsync<UpdateResultRequest>(Json, ct);
                Reports.Add(new Report(body!.RequestId, body.FromVersion, body.ToVersion, body.Status, body.Reason, body.Detail));
                return new HttpResponseMessage(ResultStatus);
            }

            if (request.Method == HttpMethod.Get && path.StartsWith("/api/agent/update/", StringComparison.Ordinal))
            {
                Downloads.Add(path);
                if (DelayBeforeBody is not null)
                {
                    await DelayBeforeBody().ConfigureAwait(false);
                }

                if (_packages.TryGetValue(path, out var bytes))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
                }
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    private sealed class FakeInstaller : IUpdateInstaller
    {
        public int ArmCalls { get; private set; }

        public int StartCalls { get; private set; }

        public int DisarmCalls { get; private set; }

        public List<string> Order { get; } = [];

        public UpdateStepResult ArmResult { get; set; } = UpdateStepResult.Success;

        public UpdateStepResult StartResult { get; set; } = UpdateStepResult.Success;

        public Func<bool> Disarm { get; set; } = () => true;

        public Action? OnDisarm { get; set; }

        public Task<UpdateStepResult> ArmGuardAsync(UpdateInstallPlan plan, CancellationToken ct)
        {
            ArmCalls++;
            Order.Add("arm");
            return Task.FromResult(ArmResult);
        }

        public Task<UpdateStepResult> StartInstallAsync(UpdateInstallPlan plan, CancellationToken ct)
        {
            StartCalls++;
            Order.Add("start");
            return Task.FromResult(StartResult);
        }

        public Task<bool> DisarmGuardAsync(CancellationToken ct)
        {
            DisarmCalls++;
            OnDisarm?.Invoke();
            return Task.FromResult(Disarm());
        }
    }

    private sealed class Rig
    {
        public Rig(AgentSelfUpdateAgentTests t)
        {
            Server = new FakeServer();
            Installer = new FakeInstaller { Disarm = () => DisarmResult };
            Http = new HttpClient(Server, disposeHandler: false) { BaseAddress = new Uri(AgentSelfUpdateAgentTests.Server + "/") };
            Updater = new AgentUpdater(
                new AgentOptions { ServerUrl = AgentSelfUpdateAgentTests.Server },
                t._dataDir,
                NullLogger.Instance,
                "rpm",
                Installer,
                downloadClientFactory: () => new HttpClient(Server, disposeHandler: false),
                now: () => DateTimeOffset.UtcNow,
                freeSpace: _ => FreeBytes);
        }

        public FakeServer Server { get; }

        public FakeInstaller Installer { get; }

        public HttpClient Http { get; }

        public AgentUpdater Updater { get; }

        public long FreeBytes { get; set; } = long.MaxValue;

        public bool DisarmResult { get; set; } = true;

        public UpdateStepResult ArmResult
        {
            get => Installer.ArmResult;
            set => Installer.ArmResult = value;
        }
    }
}
