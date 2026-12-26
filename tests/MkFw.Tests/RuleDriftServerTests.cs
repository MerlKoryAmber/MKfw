using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

/// <summary>Сервер: расхождения правил, «Вернуть», отметки (ADR-0009).</summary>
public sealed class RuleDriftServerTests(MkFwWebApplicationFactory factory) : IClassFixture<MkFwWebApplicationFactory>
{
    [Fact]
    public async Task Поведение_наследуется_хост_группа_общая()
    {
        var id = await AppliedHostAsync();
        Assert.Equal((DriftAction.Mark, "из общих настроек"), await EffectiveAsync(id));
        await On<ISettingsService>(s => s.SetAsync(SettingRegistry.DriftActionKey, nameof(DriftAction.Restore), "admin", UserRole.Admin));
        try
        {
            Assert.Equal(DriftAction.Restore, (await EffectiveAsync(id)).Item1);
            await On<HostGroupService>(g => g.CreateAsync(
                new HostGroupDraft("drift-" + id.ToString("N")[..6], null, 0, null, null, null, null, null, [id], [], DriftAction.Mark), "admin", UserRole.Admin));
            var fromGroup = await EffectiveAsync(id);
            Assert.Equal(DriftAction.Mark, fromGroup.Item1);
            Assert.Contains("из группы", fromGroup.Item2, StringComparison.Ordinal);
            await On<HostApplyService>(a => a.SetDriftActionsAsync(id, DriftAction.Restore, null, "admin", UserRole.Admin));
            Assert.Equal((DriftAction.Restore, "задано на хосте"), await EffectiveAsync(id));
        }
        finally
        {
            await On<ISettingsService>(s => s.SetAsync(SettingRegistry.DriftActionKey, nameof(DriftAction.Mark), "admin", UserRole.Admin));
        }
    }

    [Fact]
    public async Task Расхождение_видно_возврат_ждёт_агента_и_снимается_его_ответом()
    {
        var id = await AppliedHostAsync();
        Assert.Equal("Применено", (await StatusAsync(id)).TextRu);
        await Assert.ThrowsAsync<InvalidOperationException>(() => RestoreAsync(id));

        var future = DateTimeOffset.UtcNow.AddDays(3);
        await ReportAsync(id, new DriftReportRequest
        {
            Version = 1, State = DriftStates.Drift, SinceUtc = future, MissingCount = 22,
            Missing = [new FirewallRuleDto { Name = "MKFW 009 Правило", Direction = "In", Action = "Allow", Protocol = "TCP", LocalPorts = "22", RemoteAddresses = "10.0.0.0/24" }],
            Events = [new DriftEventDto { Kind = DriftEventKinds.Removed, FirstAtUtc = future, LastAtUtc = future, Offline = true, Missing = 22 }],
        });
        var s = await StatusAsync(id);
        Assert.True(s.Drift);
        Assert.False(s.NotApplied);
        Assert.Equal("Расхождение", s.TextRu);
        Assert.True(s.DriftSinceUtc <= DateTimeOffset.UtcNow);
        Assert.Equal((22, "Разрешить TCP 22 из 10.0.0.0/24 (MKFW 009 Правило)"), (s.Details!.MissingCount, s.Details.Missing[0]));
        var audit = await LastAuditAsync(id, AuditActions.HostDriftEvent);
        Assert.Contains("не хватает: 22", audit, StringComparison.Ordinal);
        Assert.Contains("без связи", audit, StringComparison.Ordinal);

        await RestoreAsync(id);
        var request = (await HostAsync(id)).RestoreRequestId!.Value;
        await RestoreAsync(id); // повтор не меняет поручение
        Assert.Equal(request, (await HostAsync(id)).RestoreRequestId);
        Assert.Contains("возврат запрошен", (await StatusAsync(id)).TextRu, StringComparison.Ordinal);

        await ReportAsync(id, new DriftReportRequest { Version = 1, State = DriftStates.Ok, RestoreRequestId = Guid.NewGuid() });
        Assert.Equal(request, (await HostAsync(id)).RestoreRequestId); // ответ на чужое поручение
        await ReportAsync(id, new DriftReportRequest { Version = 1, State = DriftStates.Ok, RestoreRequestId = request });
        Assert.Null((await HostAsync(id)).RestoreRequestId);
        Assert.Equal("Применено", (await StatusAsync(id)).TextRu);
    }

    [Fact]
    public async Task Не_применено_видно_после_правки_в_панели_и_при_пустом_агенте()
    {
        var id = await AppliedHostAsync();
        await On<HostApplyService>(a => a.AddRuleAsync(
            id, new HostRuleDraft { Order = -1, Action = RuleAction.Allow, Protocol = RuleProtocol.Tcp, Ports = "8081", Enabled = true }, "admin", UserRole.Admin));
        var s = await StatusAsync(id);
        Assert.Equal((true, false, "Не применено"), (s.NotApplied, s.Drift, s.TextRu));

        // «Применить» снимает и отметку, и старое расхождение
        await ReportAsync(id, new DriftReportRequest { Version = 1, State = DriftStates.Drift, MissingCount = 1 });
        Assert.Equal("Расхождение · Не применено", (await StatusAsync(id)).TextRu);
        await RestoreAsync(id);
        await ApplyAsync(id, 2);
        Assert.Equal("Применено", (await StatusAsync(id)).TextRu);
        Assert.Null((await HostAsync(id)).RestoreRequestId);

        // агента переустановили
        await ReportAsync(id, new DriftReportRequest { Version = 0, State = DriftStates.NoSet });
        s = await StatusAsync(id);
        Assert.Equal((true, "Набора на хосте нет"), (s.NotApplied, s.TextRu));
        Assert.Contains("Применить", await LastAuditAsync(id, AuditActions.HostDriftEvent), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Без_связи_панель_называет_давность()
    {
        var s = await StatusAsync(await AppliedHostAsync());
        var seen = DateTimeOffset.Parse("2026-12-26T11:15:00Z");
        Assert.Equal("Применено, по данным на 26.12 14:15 МСК, связи нет", s.TextFor(HostConnectionStatus.Offline, seen));
        Assert.Equal("Применено", s.TextFor(HostConnectionStatus.Online, seen));
    }

    [Fact]
    public async Task Наблюдение_не_даёт_вернуть_и_мусор_не_принимается()
    {
        var id = await AppliedHostAsync();
        await ReportAsync(id, new DriftReportRequest { Version = 1, State = DriftStates.Drift, MissingCount = 1 });
        var reader = "ro-" + Guid.NewGuid().ToString("N")[..6];
        await On<IUserService>(u => u.CreateAsync("admin", UserRole.Admin, reader, "Ro", UserRole.ReadOnly, "Passw0rd!"));
        await Assert.ThrowsAsync<PanelAccessException>(() => On<HostApplyService>(a => a.RequestRestoreAsync(id, reader, UserRole.ReadOnly)));

        await On<HostApplyService>(a => a.SetModeAsync(id, HostMode.MonitorOnly, "admin", UserRole.Admin));
        await Assert.ThrowsAsync<InvalidOperationException>(() => RestoreAsync(id));

        await Assert.ThrowsAsync<AgentProtocolException>(() => ReportAsync(id, new DriftReportRequest { Version = 1, State = "None" }));
        await Assert.ThrowsAsync<AgentProtocolException>(() => ReportAsync(id, new DriftReportRequest { Version = 1, State = "7" }));
        await Assert.ThrowsAsync<AgentProtocolException>(() => ReportAsync(id, new DriftReportRequest { Version = 1, State = DriftStates.Ok, Events = [null!] }));
        await Assert.ThrowsAsync<AgentProtocolException>(() => ReportAsync(id, new DriftReportRequest { Version = 1, State = DriftStates.Drift, Missing = [null!] }));
        await Assert.ThrowsAsync<AgentProtocolException>(() => ReportAsync(id, new DriftReportRequest
        {
            Version = 1, State = DriftStates.Drift, Missing = Enumerable.Repeat(new FirewallRuleDto { Name = "x", Direction = "In", Action = "Allow" }, 101).ToList(),
        }));
    }

    /// <summary>Одно длинное описание не должно скрывать само расхождение.</summary>
    [Fact]
    public async Task Длинные_поля_укорачиваются_а_расхождение_принимается()
    {
        var id = await AppliedHostAsync();
        var big = new string('1', 200_000);
        await ReportAsync(id, new DriftReportRequest
        {
            Version = 1, State = DriftStates.Drift, MissingCount = 1, Note = big, Error = big,
            Missing = [new FirewallRuleDto { Name = big, Direction = "In", Action = big, Protocol = big, LocalPorts = big, RemoteAddresses = big }],
            Events = [new DriftEventDto { Kind = DriftEventKinds.Removed, FirstAtUtc = DateTimeOffset.UtcNow, LastAtUtc = DateTimeOffset.UtcNow, Missing = 1, Detail = big }],
        });
        Assert.True((await StatusAsync(id)).Drift);
        Assert.InRange((await HostAsync(id)).DriftJson!.Length, 500, 4000);
        Assert.InRange((await LastAuditAsync(id, AuditActions.HostDriftEvent)).Length, 500, 1200);
    }

    [Fact]
    public async Task Старое_поручение_вернуть_не_срабатывает_после_смены_режима()
    {
        var id = await AppliedHostAsync();
        await ReportAsync(id, new DriftReportRequest { Version = 1, State = DriftStates.Drift, MissingCount = 1 });
        await RestoreAsync(id);
        await On<HostApplyService>(a => a.SetModeInheritedAsync(id, true, "admin", UserRole.Admin)); // общий режим — наблюдение
        await On<PollService>(p => p.PollAsync(id, "D" + id.ToString("N"), new PollRequest { Hostname = "h", IpAddresses = [], OsName = "L", OsVersion = "1", AgentVersion = "0.17.1" }, default));
        Assert.Null((await HostAsync(id)).RestoreRequestId);
    }

    private async Task<Guid> AppliedHostAsync()
    {
        var id = Guid.NewGuid();
        await On<MkFwDbContext>(async db =>
        {
            db.Hosts.Add(new Host
            {
                Id = id, MachineId = "d-" + id.ToString("N"), Hostname = "drift-" + id.ToString("N")[..6],
                OsFamily = OsFamily.Linux, OsName = "Linux", OsVersion = "1", IpAddresses = "[\"10.0.0.9\"]",
                AgentVersion = "0.17.0", EnrolledAtUtc = DateTimeOffset.UtcNow, LastSeenAtUtc = DateTimeOffset.UtcNow,
            });
            db.Set<AgentCertificate>().Add(new AgentCertificate
            {
                Thumbprint = "D" + id.ToString("N").ToUpperInvariant(), HostId = id, SerialNumber = "1", IssuedAtUtc = DateTimeOffset.UtcNow,
                NotBeforeUtc = DateTimeOffset.UtcNow.AddDays(-1), NotAfterUtc = DateTimeOffset.UtcNow.AddDays(20),
            });
            await db.SaveChangesAsync();
        });
        await On<HostApplyService>(a => a.SetModeAsync(id, HostMode.Enforce, "admin", UserRole.Admin));
        await AcceptAsync(id, 1);
        return id;
    }

    private async Task ApplyAsync(Guid id, long version)
    {
        await On<HostApplyService>(a => a.RequestApplyAsync(id, "admin", UserRole.Admin));
        await AcceptAsync(id, version);
    }

    private Task AcceptAsync(Guid id, long version) => On<HostApplyService>(a => a.AcceptApplyResultAsync(
        id, new ApplyResultRequest { Version = version, Status = nameof(ApplyResultStatus.Applied) }));

    private Task RestoreAsync(Guid id) => On<HostApplyService>(a => a.RequestRestoreAsync(id, "admin", UserRole.Admin));

    private Task ReportAsync(Guid id, DriftReportRequest r) => On<HostApplyService>(a => a.AcceptDriftAsync(id, r));

    private Task<HostRuleStatus> StatusAsync(Guid id) => Ask<HostRuleStatusService, HostRuleStatus>(async s =>
    {
        var one = (await s.GetAsync(id))!;
        Assert.Equal(one.TextRu, (await s.GetAllAsync())[id].TextRu);
        return one;
    });

    private Task<Host> HostAsync(Guid id) => Ask<MkFwDbContext, Host>(db => db.Hosts.AsNoTracking().SingleAsync(h => h.Id == id));

    private Task<(DriftAction, string)> EffectiveAsync(Guid id) => Ask<EffectiveHostConfigService, (DriftAction, string)>(async e =>
    {
        var cfg = await e.ResolveAsync(id);
        return (cfg.DriftAction, cfg.DriftActionSourceRu);
    });

    private Task<string> LastAuditAsync(Guid id, string action) => Ask<MkFwDbContext, string>(async db =>
        (await db.AuditEntries.AsNoTracking().Where(a => a.Action == action && a.Target == id.ToString("D")).ToListAsync())
        .OrderBy(a => a.Id).Last().After!);

    private Task On<T>(Func<T, Task> act)
        where T : notnull => Ask<T, bool>(async s =>
    {
        await act(s);
        return true;
    });

    private async Task<TResult> Ask<T, TResult>(Func<T, Task<TResult>> ask)
        where T : notnull
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await ask(scope.ServiceProvider.GetRequiredService<T>());
    }
}
