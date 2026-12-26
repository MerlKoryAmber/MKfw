using System.Net;
using MkFw.Agent.Apply;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;

namespace MkFw.Tests;

/// <summary>Агент: сверка правил, настройка возврата, память без связи (ADR-0009).</summary>
public sealed class AgentDriftTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("mkfw-drift-").FullName;
    private DateTimeOffset _now = DateTimeOffset.Parse("2026-12-26T08:00:00Z");

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { /* временный каталог */ }
    }

    // ---------- nft: снято с nft 1.0.9 на AlmaLinux 10

    private const string Chain =
        """{"chain": {"family": "inet", "table": "mkfw", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": -10, "policy": "accept"}}""";
    private const string Lo =
        """{"rule": {"family": "inet", "table": "mkfw", "chain": "input", "handle": 2, "comment": "mkfw:base:lo", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"accept": null}]}}""";
    private const string ServerRule =
        """{"rule": {"family": "inet", "table": "mkfw", "chain": "input", "handle": 3, "comment": "mkfw:server:1", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "192.0.2.10"}}, {"accept": null}]}}""";
    private const string Mgmt =
        """{"rule": {"family": "inet", "table": "mkfw", "chain": "input", "handle": 5, "comment": "mkfw:management:2", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "192.0.2.0", "len": 24}}}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [22, 9090]}}}, {"accept": null}]}}""";

    private static string Table(params string[] items) =>
        """{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "x", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "mkfw", "handle": 10}}, """
        + string.Join(", ", items) + "]}";

    private static DriftCheck Compare(string before, string after) =>
        NftTableState.Compare(1, NftTableState.Parse(before)!, NftTableState.Parse(after));

    [Fact]
    public void Номера_и_счётчики_nft_не_расхождение()
    {
        var counted = Lo.Replace("{\"accept\"", "{\"counter\": {\"packets\": 1, \"bytes\": 60}}, {\"accept\"", StringComparison.Ordinal);
        Assert.Equal(DriftStates.Ok, Compare(Table(Chain, Lo, Mgmt), Table(Chain, Lo, Mgmt).Replace("\"handle\": 5", "\"handle\": 77", StringComparison.Ordinal)).State);
        Assert.Equal(DriftStates.Ok, Compare(Table(Chain, counted), Table(Chain, counted.Replace("60", "9000", StringComparison.Ordinal))).State);
        Assert.Equal(DriftStates.Drift, Compare(Table(Chain, Lo), Table(Chain, counted)).State);
    }

    [Fact]
    public void Видно_что_снято_что_добавлено_и_смену_порядка()
    {
        var all = Table(Chain, Lo, ServerRule, Mgmt);
        var lost = Compare(all, Table(Chain, Lo, ServerRule));
        Assert.Equal("Разрешить TCP 22,9090 из 192.0.2.0/24 (адреса управления)", DriftText.RuleRu(Assert.Single(lost.Missing)));
        Assert.Empty(lost.Extra);

        var added = Compare(Table(Chain, Lo), all);
        Assert.Equal(2, added.Extra.Count);
        Assert.Equal("Разрешить из 192.0.2.10 (сервер управления)", DriftText.RuleRu(added.Extra[0]));

        Assert.Contains("порядок", Compare(all, Table(Chain, Lo, Mgmt, ServerRule)).Note, StringComparison.Ordinal);
        Assert.Contains("цепочки", Compare(all, all.Replace("\"policy\": \"accept\"", "\"policy\": \"drop\"", StringComparison.Ordinal)).Note, StringComparison.Ordinal);

        var gone = NftTableState.Compare(1, NftTableState.Parse(all)!, NftTableState.Parse(""));
        Assert.Equal(3, gone.Missing.Count);
        Assert.Contains("удалена", gone.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Linux_сверяет_с_прочитанным_после_записи_и_возвращает()
    {
        var nft = new FakeNft();
        var store = new AppliedRulesStore(_dir);
        var applier = new NftApplier(nft, store, new NoFirewalld());
        Assert.Equal(DriftStates.NoSet, applier.Check()!.State);

        var outcome = await applier.ApplyAsync(
            new DesiredStateDto { Version = 1, Hash = "h", ConfirmWindowSeconds = 15, Rules = [] },
            "Enforce", "https://192.0.2.10:8444/", _dir,
            () => new HttpClient(new Always()) { BaseAddress = new Uri("https://192.0.2.10:8444/") },
            containerPorts: []);
        Assert.Equal(nameof(ApplyResultStatus.Applied), outcome.Status);
        Assert.Equal(DriftStates.Ok, applier.Check()!.State);

        nft.Json = Table(Chain, Lo);
        Assert.Equal(DriftStates.Drift, applier.Check()!.State);
        nft.VersionText = "nftables v1.1.0";
        Assert.Contains("версия nft", applier.Check()!.Note, StringComparison.Ordinal);
        nft.Json = "";
        Assert.Equal(DriftStates.Drift, applier.Check()!.State);

        Assert.Equal(nameof(ApplyResultStatus.Rejected), applier.RestoreConfirmed(At("192.0.2.99"))!.Status);
        Assert.Equal("", nft.Json);
        Assert.Equal(nameof(ApplyResultStatus.Applied), applier.RestoreConfirmed(At("192.0.2.10"))!.Status);
        Assert.Equal(DriftStates.Ok, applier.Check()!.State);

        // не прочиталось — это «не удалось проверить», а не «правила сняты»
        nft.Broken = true;
        Assert.Equal(DriftStates.Error, applier.Check()!.State);
    }

    // ---------- монитор

    [Fact]
    public void По_умолчанию_только_отмечает_и_сообщает_один_раз()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        m.Tick(online: true);
        Assert.Equal(DriftStates.Ok, Send(m)!.State);

        host.Lose();
        m.Tick(online: true);
        m.Tick(online: true);
        Assert.Equal(0, host.Restores);
        var report = Send(m)!;
        Assert.Equal((DriftStates.Drift, 1, _now), (report.State, report.MissingCount, report.SinceUtc));
        Assert.Equal((DriftEventKinds.Removed, 1), (Assert.Single(report.Events).Kind, report.Events[0].Count));

        m.Tick(online: true);
        Assert.Null(m.BuildReport(null));

        host.Lost = null; // администратор хоста вернул сам
        m.Tick(online: true);
        Assert.Equal(DriftEventKinds.Resolved, Assert.Single(Send(m)!.Events).Kind);
    }

    [Theory]
    [InlineData(DriftActions.Restore, DriftActions.Same, true, true)]
    [InlineData(DriftActions.Restore, DriftActions.Same, false, true)]
    [InlineData(DriftActions.Restore, DriftActions.Mark, false, false)]
    [InlineData(DriftActions.Mark, DriftActions.Restore, false, true)]
    [InlineData(DriftActions.Mark, DriftActions.Restore, true, false)]
    [InlineData(DriftActions.Mark, DriftActions.Same, false, false)]
    public void Возврат_по_настройке_сервера(string action, string offline, bool online, bool restored)
    {
        var host = new FakeHost();
        var m = Monitor(host);
        m.ApplySettings(Poll(action, offline));
        host.Lose();
        m.Tick(online);
        Assert.Equal(restored ? 1 : 0, host.Restores);
    }

    [Fact]
    public void Без_связи_настройка_и_события_переживают_перезапуск_агента()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        m.ApplySettings(Poll(DriftActions.Mark, DriftActions.Restore));
        host.Lose();
        m.Tick(online: false);
        Assert.Equal(1, host.Restores);

        _now += TimeSpan.FromMinutes(5);
        var after = Monitor(host);
        Assert.Equal(TimeSpan.FromSeconds(90), after.CheckEvery);
        host.Lose();
        after.Tick(online: false);
        Assert.Equal(2, host.Restores);
        after.Tick(online: true);

        var events = Send(after)!.Events;
        Assert.Equal([DriftEventKinds.Removed, DriftEventKinds.Restored], events.Select(e => e.Kind));
        Assert.All(events, e => Assert.True(e.Offline));
        Assert.All(events, e => Assert.Equal(2, e.Count));
        Assert.Equal(TimeSpan.FromMinutes(5), events[0].LastAtUtc - events[0].FirstAtUtc);
        Assert.Null(after.BuildReport(null));
    }

    [Fact]
    public void Неотправленный_отчёт_повторяется_а_спор_программ_не_заваливает_журнал()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        m.ApplySettings(Poll(DriftActions.Restore, DriftActions.Same));
        host.Lose();
        m.Tick(online: true);
        Assert.Equal(2, m.BuildReport(null)!.Events.Count);
        Assert.Equal(2, Send(m)!.Events.Count); // первый не дошёл

        for (var i = 0; i < 30; i++)
        {
            _now += TimeSpan.FromMinutes(1);
            host.Lose();
            m.Tick(online: true);
            Assert.Null(m.BuildReport(null));
        }

        _now += DriftMonitor.RepeatEvery;
        Assert.All(Send(m)!.Events, e => Assert.Equal(30, e.Count));
    }

    [Fact]
    public void Вернуть_из_панели_выполняется_и_при_выключенном_автовозврате()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        host.Lose();
        m.Tick(online: true);
        Send(m);

        var id = Guid.NewGuid();
        host.RestoreFails = "сбой записи";
        m.RestoreByRequest();
        var failed = Send(m, id)!;
        Assert.Equal((DriftStates.Drift, "сбой записи", id), (failed.State, failed.Error, failed.RestoreRequestId));

        host.RestoreFails = null;
        m.RestoreByRequest();
        var done = Send(m, id)!;
        Assert.Equal((DriftStates.Ok, null), (done.State, done.Error));
        Assert.Equal(DriftEventKinds.Restored, Assert.Single(done.Events).Kind);
    }

    [Fact]
    public void Новое_применение_не_считается_самовозвратом()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        host.Lose();
        m.Tick(online: true);
        Send(m);
        (host.Lost, host.Version) = (null, 2);
        m.Tick(online: true);
        Assert.Empty(Send(m)!.Events);
    }

    /// <summary>Таблица nft при перезагрузке исчезает сама — это не чужое вмешательство.</summary>
    [Theory]
    [InlineData("boot-1", "boot-1", 2)]
    [InlineData("boot-1", "boot-2", 0)]
    [InlineData(null, null, 2)]
    public void Старт_ставит_набор_всегда_а_событие_пишет_только_о_вмешательстве(string? boot, string? next, int events)
    {
        var host = new FakeHost();
        Monitor(host, boot);
        host.Lose();
        var m = Monitor(host, next);
        Assert.Null(host.Lost);
        m.Tick(online: true);
        Assert.Equal(events, Send(m)!.Events.Count);
    }

    [Fact]
    public void Сбой_проверки_не_расхождение_и_не_лечится_возвратом()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        m.ApplySettings(Poll(DriftActions.Restore, DriftActions.Same));
        host.Unreadable = true;
        m.Tick(online: true);
        Assert.Equal(0, host.Restores);
        var report = Send(m)!;
        Assert.Equal(DriftStates.Error, report.State);
        Assert.Empty(report.Events);
    }

    [Fact]
    public void Поручение_вернуть_при_незавершённом_откате_не_закрывается_молча()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        host.Lose();
        m.Tick(online: true);
        Send(m);
        host.Unfinished = true;
        m.RestoreByRequest();
        var report = Send(m, Guid.NewGuid())!;
        Assert.Equal((0, DriftStates.Error), (host.Restores, report.State));
        Assert.Contains("не завершён откат", report.Error, StringComparison.Ordinal);

        host.Unfinished = false;
        m.Tick(online: true);
        Assert.Equal(DriftStates.Drift, Send(m)!.State);
    }

    [Fact]
    public void Откат_агента_не_выдаётся_за_чужой_возврат()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        host.Lose();
        m.Tick(online: true);
        Send(m);
        host.Lost = null; // новый набор не подтвердился, агент вернул прежний
        m.RolledBack();
        m.Tick(online: true);
        var report = Send(m)!;
        Assert.Equal(DriftStates.Ok, report.State);
        Assert.Empty(report.Events);
    }

    [Fact]
    public void Перезапуск_не_повторяет_уже_записанное_расхождение()
    {
        var host = new FakeHost();
        var m = Monitor(host);
        host.Lose();
        m.Tick(online: true);
        Send(m);
        var after = Monitor(host);
        after.Tick(online: true);
        Assert.Equal(DriftEventKinds.Restored, Assert.Single(Send(after)!.Events).Kind);
    }

    [Fact]
    public void Недоступный_файл_памяти_не_мешает_поставить_правила()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "drift-state.json")); // ни прочитать, ни записать
        var host = new FakeHost();
        host.Lose();
        var m = Monitor(host);
        Assert.Null(host.Lost);
        m.Tick(online: true);
        Assert.Equal(DriftStates.Ok, Send(m)!.State);
    }

    [Fact]
    public void Источник_виден_и_в_длинном_правиле_контейнеров()
    {
        var ports = string.Join(", ", Enumerable.Range(10000, 300));
        var names = string.Join(", ", Enumerable.Range(1, 9).Select(i => """{"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": "br-#aaaaaaaaaa*"}}""".Replace("#", i.ToString(), StringComparison.Ordinal)));
        var rule = """{"rule": {"family": "inet", "table": "mkfw", "chain": "prerouting", "handle": 9, "comment": "mkfw:host:9", "expr": [@N, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "192.0.2.7"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [@P]}}}, {"accept": null}]}}"""
            .Replace("@N", names, StringComparison.Ordinal).Replace("@P", ports, StringComparison.Ordinal);
        var missing = Assert.Single(Compare(Table(Chain, rule), Table(Chain)).Missing);
        Assert.InRange(missing.LocalPorts!.Length, 100, 201);
        Assert.Contains("из 192.0.2.7", DriftText.RuleRu(missing), StringComparison.Ordinal);
    }

    private DriftMonitor Monitor(FakeHost host, string? boot = "boot-1")
    {
        var m = new DriftMonitor(host, () => At("192.0.2.10"), _dir, now: () => _now);
        m.Start(boot);
        return m;
    }

    private static DriftReportRequest? Send(DriftMonitor m, Guid? restore = null)
    {
        var report = m.BuildReport(restore);
        m.Delivered();
        return report;
    }

    private static PollResponse Poll(string action, string offline) => new()
    {
        PollIntervalSeconds = 300, JitterPercent = 0, RenewCertificate = false, Mode = "Enforce",
        DriftAction = action, DriftOfflineAction = offline, DriftCheckSeconds = 90,
    };

    private static ServerAccessGuard.ServerEndpoint At(string ip) => new([IPAddress.Parse(ip)], 8444, false);

    private sealed class FakeHost : IHostApplier
    {
        public string? Lost { get; set; }
        public long Version { get; set; } = 1;
        public int Restores { get; private set; }
        public string? RestoreFails { get; set; }
        public bool Unreadable { get; set; }
        public bool Unfinished { get; set; }

        public void Lose() => Lost = "x";

        public DriftCheck? Check() => Unfinished ? null : Unreadable
            ? new DriftCheck(DriftStates.Error, Version) { Error = "не читается" }
            : Lost is null
                ? new DriftCheck(DriftStates.Ok, Version)
                : new DriftCheck(DriftStates.Drift, Version) { Missing = [new FirewallRuleDto { Name = Lost, Direction = "In", Action = "Allow" }], Fingerprint = Lost };

        public ApplyOutcome? RestoreConfirmed(ServerAccessGuard.ServerEndpoint server)
        {
            Restores++;
            if (RestoreFails is not null) return new ApplyOutcome(nameof(ApplyResultStatus.Rejected), RestoreFails, Version);
            Lost = null;
            return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, Version);
        }

        public void RestoreAtStartup() => Lost = null;
        public ApplyOutcome? RecoverIncompleteTransaction() => null;
        public ApplyOutcome ClearAll() => throw new NotSupportedException();
        public Task<ApplyOutcome> ApplyAsync(DesiredStateDto desired, string mode, string serverUrl, string dataDir, Func<HttpClient> createConfirmClient, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class FakeNft : INftCmd
    {
        public string Json { get; set; } = "";
        public bool Broken { get; set; }
        public string VersionText { get; set; } = "nftables v1.0.9";
        public bool IsAvailable() => true;
        public string Version() => VersionText;

        public (int ExitCode, string Stdout, string Stderr) ApplyFile(string nftScript, TimeSpan timeout)
        {
            Json = Table(Chain, Lo, ServerRule);
            return (0, "", "");
        }

        public string ListMkFwTableJson(TimeSpan timeout) => Broken ? throw new NftCmdException("нет прав") : Json;
        public (int ExitCode, string Stdout, string Stderr) DeleteMkFwTable(TimeSpan timeout) => (0, Json = "", "");
        public string ListRulesetJson(TimeSpan timeout) => "{\"nftables\":[]}";
    }

    private sealed class NoFirewalld : IFirewallCmd
    {
        public (int ExitCode, string Stdout, string Stderr) Run(IReadOnlyList<string> args, TimeSpan timeout) => (1, "", "not running");
    }

    private sealed class Always : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
    }
}
