using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

/// <summary>Выкатка «Обновление агента» (Kind=AgentUpdate): цели, успех, сбой, таймаут, пауза, «Продолжить», автообновление.</summary>
[Collection("Stage5c")] // общие RolloutTestHooks с Stage5c: не параллелить
public sealed class AgentSelfUpdateRolloutTests : IClassFixture<MkFwWebApplicationFactory>, IDisposable
{
    private const string ServerVersion = "98.1.0";
    private const string OldAgent = "0.13.0";

    private readonly MkFwWebApplicationFactory _factory;
    private readonly string _packagePath;
    private readonly IDisposable _versionScope;

    public AgentSelfUpdateRolloutTests(MkFwWebApplicationFactory factory)
    {
        _factory = factory;
        var root = AgentInstallScripts.PackagesRoot();
        Directory.CreateDirectory(root);
        _packagePath = Path.Combine(root, AgentInstallScripts.RpmFileName(ServerVersion));
        File.WriteAllBytes(_packagePath, [1, 2, 3, 4, 5]);
        _versionScope = AgentInstallScripts.OverrideProductVersionForTests(ServerVersion);
    }

    public void Dispose()
    {
        _versionScope.Dispose();
        try
        {
            File.Delete(_packagePath);
        }
        catch (IOException)
        {
            // best-effort
        }
    }

    // ───────── цели ─────────

    [Fact]
    public async Task Цели_только_принятые_не_отозванные_с_версией_ниже_сервера_и_форматом()
    {
        await ResetAsync();
        var ok = await AddHostAsync("t-ok", OldAgent, "rpm");
        var manual = await AddHostAsync("t-manual", "0.12.8", "rpm");
        var noFormat = await AddHostAsync("t-noformat", OldAgent, null);
        var current = await AddHostAsync("t-current", ServerVersion, "rpm");
        var noPackage = await AddHostAsync("t-nopkg", OldAgent, "deb"); // deb-пакета версии сервера нет
        var revoked = await AddHostAsync("t-revoked", OldAgent, "rpm", h => h.IsRevoked = true);
        var pending = await AddHostAsync("t-pending", OldAgent, "rpm", h => h.ApprovalState = ApprovalState.Pending);

        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var candidates = (await rollout.GetAgentUpdateCandidatesAsync(null)).ToDictionary(c => c.HostId);

        Assert.True(candidates[ok.Id].Eligible);
        Assert.Contains("устарел", candidates[ok.Id].NoteRu, StringComparison.Ordinal);
        Assert.False(candidates[manual.Id].Eligible);
        Assert.Contains("вручную", candidates[manual.Id].NoteRu, StringComparison.Ordinal);
        Assert.False(candidates[noFormat.Id].Eligible);
        Assert.Contains("вручную", candidates[noFormat.Id].NoteRu, StringComparison.Ordinal);
        Assert.False(candidates[current.Id].Eligible);
        Assert.Contains("актуален", candidates[current.Id].NoteRu, StringComparison.Ordinal);
        Assert.False(candidates[noPackage.Id].Eligible);
        Assert.Contains("нет пакета", candidates[noPackage.Id].NoteRu, StringComparison.Ordinal);
        Assert.DoesNotContain(revoked.Id, candidates.Keys);
        Assert.DoesNotContain(pending.Id, candidates.Keys);

        var id = await rollout.StartAgentUpdateAsync([ok.Id], 20, "admin", UserRole.Admin);
        var d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutKind.AgentUpdate, d.Kind);
        Assert.Equal(ServerVersion, d.TargetAgentVersion);
        Assert.Null(d.PolicyId);
        Assert.Equal(RolloutStatus.Running, d.Status);
        Assert.Equal(ok.Id, Assert.Single(d.Hosts).HostId);
    }

    [Fact]
    public async Task Нет_целей_или_пробный_не_цель_старт_отклоняется()
    {
        await ResetAsync();
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var none = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rollout.StartAgentUpdateAsync([Guid.NewGuid()], 20, "admin", UserRole.Admin));
        Assert.Contains("Нет хостов для обновления", none.Message, StringComparison.Ordinal);

        var ok = await AddHostAsync("t-ok2", OldAgent, "rpm");
        var manual = await AddHostAsync("t-man2", "0.12.0", "rpm");
        var notTarget = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rollout.StartAgentUpdateAsync([ok.Id, manual.Id], 20, "admin", UserRole.Admin));
        Assert.Contains("Пробный хост не входит в цели", notTarget.Message, StringComparison.Ordinal);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rollout.StartAgentUpdateAsync([], 20, "admin", UserRole.Admin));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rollout.StartAgentUpdateAsync([ok.Id], 0, "admin", UserRole.Admin));
    }

    [Fact]
    public async Task Группа_ограничивает_цели()
    {
        await ResetAsync();
        var a = await AddHostAsync("g-a", OldAgent, "rpm");
        var b = await AddHostAsync("g-b", OldAgent, "rpm");
        var c = await AddHostAsync("g-c", OldAgent, "rpm");
        await using var scope = _factory.Services.CreateAsyncScope();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var g = await groups.CreateAsync(
            new HostGroupDraft("G-" + Guid.NewGuid().ToString("N")[..6], null, 0, null, null, null, null, null, [a.Id, b.Id], []),
            "admin", UserRole.Admin);

        var id = await rollout.StartAgentUpdateAsync([a.Id], 20, "admin", UserRole.Admin, groupId: g.Id);
        var ids = (await rollout.GetAsync(id))!.Hosts.Select(h => h.HostId).ToHashSet();
        Assert.Equal(new Guid?[] { a.Id, b.Id }.ToHashSet(), ids);
        Assert.DoesNotContain((Guid?)c.Id, ids);
    }

    [Fact]
    public async Task Отмеченные_хосты_ограничивают_цели()
    {
        await ResetAsync();
        var a = await AddHostAsync("o-a", OldAgent, "rpm");
        var b = await AddHostAsync("o-b", OldAgent, "rpm");
        var c = await AddHostAsync("o-c", OldAgent, "rpm");
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var only = new HashSet<Guid> { a.Id, b.Id };

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rollout.StartAgentUpdateAsync([c.Id], 20, "admin", UserRole.Admin, onlyHosts: only));
        var id = await rollout.StartAgentUpdateAsync([a.Id], 20, "admin", UserRole.Admin, onlyHosts: only);
        Assert.Equal(new Guid?[] { a.Id, b.Id }.ToHashSet(), (await rollout.GetAsync(id))!.Hosts.Select(h => h.HostId).ToHashSet());
    }

    [Fact]
    public async Task Хост_в_активной_выкатке_обновления_второй_раз_не_берётся()
    {
        await ResetAsync();
        var h = await AddHostAsync("c-1", OldAgent, "rpm");
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        await rollout.StartAgentUpdateAsync([h.Id], 20, "admin", UserRole.Admin);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rollout.StartAgentUpdateAsync([h.Id], 20, "admin", UserRole.Admin));
        Assert.Contains("активной выкатке", ex.Message, StringComparison.Ordinal);
    }

    // ───────── пробные → успех → «Продолжить» ─────────

    [Fact]
    public async Task Пробные_отправлены_запрос_на_хосте_порции_ждут()
    {
        await ResetAsync();
        var hosts = await SeedAsync(4);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id, hosts[1].Id], 2, "admin", UserRole.Admin);
        await rollout.TickAsync();

        var d = (await rollout.GetAsync(id))!;
        Assert.All(d.Hosts.Where(h => h.Stage == 0), h => Assert.Equal(RolloutHostStatus.Sent, h.Status));
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));

        var pilot = await GetHostAsync(hosts[0].Id);
        Assert.NotNull(pilot.UpdateRequestId);
        Assert.Equal(ServerVersion, pilot.UpdateTargetVersion);
        Assert.Equal(HostUpdateStatus.Pending, pilot.UpdateStatus);
        Assert.NotNull(pilot.UpdateRequestedAtUtc);
        Assert.Null((await GetHostAsync(hosts[2].Id)).UpdateRequestId);
    }

    [Fact]
    public async Task Отправленный_запрос_превращается_в_AgentUpdate_ответа_poll_с_AllowNoRollback()
    {
        await ResetAsync();
        var hosts = await SeedAsync(2);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        await rollout.StartAgentUpdateAsync(
            [hosts[0].Id], 20, "admin", UserRole.Admin, allowNoRollbackHosts: new HashSet<Guid> { hosts[0].Id });
        await rollout.TickAsync();

        var host = await GetHostAsync(hosts[0].Id);
        var dto = await AgentUpdatePollBuilder.TryBuildAsync(
            host,
            scope.ServiceProvider.GetRequiredService<AgentUpdatePackageService>(),
            scope.ServiceProvider.GetRequiredService<ISettingsService>(),
            default);
        Assert.NotNull(dto);
        Assert.Equal(host.UpdateRequestId, dto.RequestId);
        Assert.Equal(ServerVersion, dto.Version);
        Assert.Equal("rpm", dto.Format);
        Assert.Equal(5, dto.Size);
        Assert.True(dto.AllowNoRollback);
        Assert.Null(dto.RollbackUrl); // пакета 0.13.0 на сервере нет
    }

    [Fact]
    public async Task Успех_пробных_хост_Installed_выкатка_ждёт_Продолжить_потом_порции_уходят()
    {
        await ResetAsync();
        var hosts = await SeedAsync(3);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 2, "admin", UserRole.Admin);
        await rollout.TickAsync();

        await SetUpdateResultAsync(hosts[0].Id, HostUpdateStatus.Installed, agentVersion: ServerVersion);
        await rollout.TickAsync();
        var d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutHostStatus.Applied, d.Hosts.Single(h => h.HostId == hosts[0].Id).Status);
        Assert.Equal(RolloutStatus.WaitingApproval, d.Status);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));

        // сколько ни тикай — сами порции не уходят
        await rollout.TickAsync();
        await rollout.TickAsync();
        d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutStatus.WaitingApproval, d.Status);
        Assert.Null((await GetHostAsync(hosts[1].Id)).UpdateRequestId);

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutStatus.Running, d.Status);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Sent, h.Status));
        Assert.NotNull((await GetHostAsync(hosts[1].Id)).UpdateRequestId);

        foreach (var h in hosts.Skip(1))
        {
            await SetUpdateResultAsync(h.Id, HostUpdateStatus.Installed, agentVersion: ServerVersion);
        }

        await rollout.TickAsync();
        d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutStatus.Completed, d.Status);
        Assert.All(d.Hosts, h => Assert.Equal(RolloutHostStatus.Applied, h.Status));
    }

    [Fact]
    public async Task Успех_засчитывается_и_по_версии_агента_на_опросе()
    {
        await ResetAsync();
        var hosts = await SeedAsync(1);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();

        // отчёт Installed не дошёл, но агент опросился уже целевой версией
        await using (var s = _factory.Services.CreateAsyncScope())
        {
            var db = s.ServiceProvider.GetRequiredService<MkFwDbContext>();
            (await db.Hosts.SingleAsync(h => h.Id == hosts[0].Id)).AgentVersion = ServerVersion;
            await db.SaveChangesAsync();
        }

        await rollout.TickAsync();
        var d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutHostStatus.Applied, d.Hosts[0].Status);
        Assert.Equal(RolloutStatus.Completed, d.Status);
    }

    // ───────── сбой / пауза ─────────

    [Theory]
    [InlineData(HostUpdateStatus.Failed, "HashMismatch", "Хэш пакета не совпал", RolloutHostStatus.Failed, "Сбой на хосте")]
    [InlineData(HostUpdateStatus.RolledBack, "NoContact", "Новая версия не вышла на связь за 10 мин — возвращена версия 0.13.0", RolloutHostStatus.RolledBack, "Откат на хосте")]
    [InlineData(HostUpdateStatus.Failed, "NoRollbackPackage", "Нет пакета для отката", RolloutHostStatus.Failed, "Сбой на хосте")]
    public async Task Сбой_хоста_пауза_с_причиной_по_русски_без_кодов(
        HostUpdateStatus status, string reason, string ru, RolloutHostStatus expectRow, string pausePrefix)
    {
        await ResetAsync();
        var hosts = await SeedAsync(2);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();

        var detail = status == HostUpdateStatus.RolledBack
            ? ru + "\n---\nguard.done: outcome=rollback_ok\n[guard.log]\nraw"
            : null;
        await SetUpdateResultAsync(hosts[0].Id, status, reason, detail);
        await rollout.TickAsync();
        var d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutStatus.Paused, d.Status);
        var row = d.Hosts.Single(h => h.HostId == hosts[0].Id);
        Assert.Equal(expectRow, row.Status);
        Assert.Contains(ru.Split('\n')[0], row.Error ?? "", StringComparison.Ordinal);
        Assert.DoesNotContain("guard.done", row.Error ?? "", StringComparison.Ordinal);
        Assert.DoesNotContain(reason, row.Error ?? "", StringComparison.Ordinal);
        Assert.Contains(pausePrefix, d.PauseReason ?? "", StringComparison.Ordinal);
        Assert.DoesNotContain("guard.log", d.PauseReason ?? "", StringComparison.Ordinal);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
        Assert.Null((await GetHostAsync(hosts[1].Id)).UpdateRequestId);
    }

    [Fact]
    public async Task Продолжить_после_сбоя_пробного_пропускает_его_и_снова_ждёт_шлюз()
    {
        await ResetAsync();
        var hosts = await SeedAsync(2);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await SetUpdateResultAsync(hosts[0].Id, HostUpdateStatus.Failed, "DiskSpace");
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.Paused, (await rollout.GetAsync(id))!.Status);

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutHostStatus.Skipped, d.Hosts.Single(h => h.HostId == hosts[0].Id).Status);
        Assert.Equal(RolloutStatus.WaitingApproval, d.Status); // ни один пробный не обновился — порции не уходят
        Assert.Null((await GetHostAsync(hosts[1].Id)).UpdateRequestId);
    }

    [Fact]
    public async Task Повтор_сбойных_шлёт_новый_запрос_с_другим_RequestId()
    {
        await ResetAsync();
        var hosts = await SeedAsync(1);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var first = (await GetHostAsync(hosts[0].Id)).UpdateRequestId;
        await SetUpdateResultAsync(hosts[0].Id, HostUpdateStatus.RolledBack, "NoContact",
            "Новая версия не вышла на связь за 10 мин — возвращена версия 0.13.0");
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.Paused, (await rollout.GetAsync(id))!.Status);

        await rollout.RetryFailedAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var host = await GetHostAsync(hosts[0].Id);
        Assert.NotNull(host.UpdateRequestId);
        Assert.NotEqual(first, host.UpdateRequestId); // агент повторяет только по новому запросу
        Assert.Equal(HostUpdateStatus.Pending, host.UpdateStatus);
        Assert.Null(host.UpdateReason);
        var d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutStatus.Running, d.Status);
        Assert.Equal(RolloutHostStatus.Sent, d.Hosts[0].Status);
    }

    // ───────── таймаут ─────────

    [Fact]
    public async Task Таймаут_обновления_хоста_пауза_до_срока_ждём()
    {
        await ResetAsync();
        var hosts = await SeedAsync(1);
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentUpdateTimeoutMinutesKey, "20");
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();

        await SetSentAtAsync(id, DateTimeOffset.UtcNow.AddMinutes(-15));
        await rollout.TickAsync();
        Assert.Equal(RolloutHostStatus.Sent, (await rollout.GetAsync(id))!.Hosts[0].Status);

        await SetSentAtAsync(id, DateTimeOffset.UtcNow.AddMinutes(-21));
        await rollout.TickAsync();
        var d = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutHostStatus.TimedOut, d.Hosts[0].Status);
        Assert.Equal(RolloutStatus.Paused, d.Status);
    }

    [Fact]
    public async Task Таймаут_берётся_из_настройки_agent_update_timeout_minutes()
    {
        await ResetAsync();
        var hosts = await SeedAsync(1);
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentUpdateTimeoutMinutesKey, "5");
        try
        {
            await using var scope = _factory.Services.CreateAsyncScope();
            var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
            var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
            await rollout.TickAsync();
            await SetSentAtAsync(id, DateTimeOffset.UtcNow.AddMinutes(-6)); // меньше дефолта 20, больше настройки 5
            await rollout.TickAsync();
            Assert.Equal(RolloutHostStatus.TimedOut, (await rollout.GetAsync(id))!.Hosts[0].Status);
        }
        finally
        {
            await AuthTestHelper.SetSettingAsync(
                _factory, SettingRegistry.AgentUpdateTimeoutMinutesKey, SettingRegistry.AgentUpdateTimeoutMinutesDefault.ToString());
        }
    }

    // ───────── автообновление ─────────

    [Fact]
    public async Task Автообновление_выключено_выкатка_не_создаётся()
    {
        await ResetAsync();
        await SeedAsync(3);
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentAutoUpdateKey, "false");
        await RunAutoUpdateAsync();
        Assert.Empty(await ActiveAgentUpdatesAsync());
    }

    [Fact]
    public async Task Автообновление_заводит_выкатку_system_и_после_пробных_ждёт_Продолжить()
    {
        await ResetAsync();
        var hosts = await SeedAsync(4);
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentAutoUpdateKey, "true");
        try
        {
            await RunAutoUpdateAsync();
            var created = Assert.Single(await ActiveAgentUpdatesAsync());
            Assert.Equal("system", created.CreatedBy);
            Assert.Equal(ServerVersion, created.TargetAgentVersion);

            // второй проход при активной выкатке — новой не заводит
            await RunAutoUpdateAsync();
            Assert.Single(await ActiveAgentUpdatesAsync());

            await using var scope = _factory.Services.CreateAsyncScope();
            var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
            await rollout.TickAsync();
            var d = (await rollout.GetAsync(created.Id))!;
            var pilots = d.Hosts.Where(h => h.Stage == 0).ToList();
            Assert.Equal(2, pilots.Count);
            Assert.All(pilots, p => Assert.Equal(RolloutHostStatus.Sent, p.Status));
            Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));

            foreach (var p in pilots)
            {
                await SetUpdateResultAsync(p.HostId!.Value, HostUpdateStatus.Installed, agentVersion: ServerVersion);
            }

            for (var i = 0; i < 3; i++)
            {
                await rollout.TickAsync();
            }

            d = (await rollout.GetAsync(created.Id))!;
            Assert.Equal(RolloutStatus.WaitingApproval, d.Status); // сама не продолжает
            Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
            foreach (var h in hosts.Where(h => !pilots.Any(p => p.HostId == h.Id)))
            {
                Assert.Null((await GetHostAsync(h.Id)).UpdateRequestId);
            }

            await rollout.ContinueAsync(created.Id, "admin", UserRole.Admin);
            await rollout.TickAsync();
            d = (await rollout.GetAsync(created.Id))!;
            Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Sent, h.Status));

            await using var auditScope = _factory.Services.CreateAsyncScope();
            var audit = auditScope.ServiceProvider.GetRequiredService<MkFwDbContext>().AuditEntries.AsNoTracking();
            Assert.Contains(
                await audit.Where(a => a.Action == AuditActions.AgentAutoUpdateStart).ToListAsync(),
                a => a.Actor == "system" && a.Target == created.Id.ToString("D"));
        }
        finally
        {
            await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentAutoUpdateKey, "false");
        }
    }

    // ───────── раунд 2 ─────────

    [Fact]
    public async Task Оператор_не_может_запустить_обновление_агентов()
    {
        await ResetAsync();
        var h = await AddHostAsync("op-deny", OldAgent, "rpm");
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var op = "op-su-" + Guid.NewGuid().ToString("N")[..6];
        await users.CreateAsync("admin", UserRole.Admin, op, "Op", UserRole.Operator, "Passw0rd!");

        var ex = await Assert.ThrowsAsync<PanelAccessException>(() =>
            rollout.StartAgentUpdateAsync([h.Id], 20, op, UserRole.Operator));
        Assert.Contains("Недостаточно прав", ex.Message, StringComparison.Ordinal);
        Assert.False(PanelPermissions.Has(UserRole.Operator, PanelPermissions.AgentUpdateStart));
        Assert.True(PanelPermissions.Has(UserRole.Admin, PanelPermissions.AgentUpdateStart));
    }

    [Fact]
    public async Task Оператор_не_может_продолжить_повторить_отменить_обновление_агента()
    {
        await ResetAsync();
        var hosts = await SeedAsync(2);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var op = "op-au-" + Guid.NewGuid().ToString("N")[..6];
        await users.CreateAsync("admin", UserRole.Admin, op, "Op", UserRole.Operator, "Passw0rd!");

        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        // довести до WaitingApproval
        await rollout.TickAsync();
        await using (var s2 = _factory.Services.CreateAsyncScope())
        {
            var db = s2.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var r = await db.Rollouts.Include(x => x.Hosts).SingleAsync(x => x.Id == id);
            foreach (var rh in r.Hosts.Where(x => x.Stage == 0))
            {
                rh.Status = RolloutHostStatus.Applied;
            }

            r.Status = RolloutStatus.WaitingApproval;
            await db.SaveChangesAsync();
        }

        await Assert.ThrowsAsync<PanelAccessException>(() =>
            rollout.ContinueAsync(id, op, UserRole.Operator));
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            rollout.CancelAsync(id, op, UserRole.Operator));

        // пауза для Retry
        await using (var s3 = _factory.Services.CreateAsyncScope())
        {
            var db = s3.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var r = await db.Rollouts.Include(x => x.Hosts).SingleAsync(x => x.Id == id);
            r.Status = RolloutStatus.Paused;
            r.Hosts.First().Status = RolloutHostStatus.Failed;
            await db.SaveChangesAsync();
        }

        await Assert.ThrowsAsync<PanelAccessException>(() =>
            rollout.RetryFailedAsync(id, op, UserRole.Operator));
    }

    [Fact]
    public async Task Отмена_выкатки_закрывает_запрос_на_хосте_poll_без_AgentUpdate()
    {
        await ResetAsync();
        var hosts = await SeedAsync(1);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();

        var before = await GetHostAsync(hosts[0].Id);
        Assert.Equal(HostUpdateStatus.Pending, before.UpdateStatus);
        Assert.NotNull(before.UpdateRequestId);

        await rollout.CancelAsync(id, "admin", UserRole.Admin);
        var after = await GetHostAsync(hosts[0].Id);
        Assert.Equal(HostUpdateStatus.Failed, after.UpdateStatus);
        Assert.Equal("Cancelled", after.UpdateReason);
        // после Tick хост в Sent — RequestId оставляем (поздний Installed); Queued обнуляли бы
        Assert.NotNull(after.UpdateRequestId);

        // poll-builder: Failed → AgentUpdate не отдаём
        await using var scope2 = _factory.Services.CreateAsyncScope();
        var packages = scope2.ServiceProvider.GetRequiredService<AgentUpdatePackageService>();
        var settings = scope2.ServiceProvider.GetRequiredService<ISettingsService>();
        var hostEntity = await scope2.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts
            .AsNoTracking().SingleAsync(h => h.Id == hosts[0].Id);
        var dto = await AgentUpdatePollBuilder.TryBuildAsync(hostEntity, packages, settings, default);
        Assert.Null(dto);
    }

    [Fact]
    public async Task Активная_выкатка_политики_не_мешает_обновлению_агента()
    {
        await ResetAsync();
        var h = await AddHostAsync("kind-ok", OldAgent, "rpm");
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var policyRollout = new Rollout
        {
            Id = Guid.NewGuid(),
            Kind = RolloutKind.Policy,
            PolicyId = Guid.NewGuid(),
            PolicyName = "fake-policy",
            PolicyHash = "hash",
            BatchSize = 20,
            Status = RolloutStatus.Running,
            CreatedBy = "admin",
            Revision = 1,
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        policyRollout.Hosts.Add(new RolloutHost
        {
            Id = Guid.NewGuid(),
            RolloutId = policyRollout.Id,
            HostId = h.Id,
            HostName = h.Hostname,
            Stage = 0,
            Status = RolloutHostStatus.Queued,
        });
        db.Rollouts.Add(policyRollout);
        await db.SaveChangesAsync();

        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([h.Id], 20, "admin", UserRole.Admin);
        Assert.NotEqual(Guid.Empty, id);

        // тот же вид — конфликт
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rollout.StartAgentUpdateAsync([h.Id], 20, "admin", UserRole.Admin));
        Assert.Contains("активной выкатке", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Автообновление_после_отмены_не_создаёт_на_ту_же_версию_даже_с_новым_хостом()
    {
        await ResetAsync();
        var seeded = await SeedAsync(2);
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentAutoUpdateKey, "true");
        try
        {
            await RunAutoUpdateAsync();
            var created = Assert.Single(await ActiveAgentUpdatesAsync());
            await using var scope = _factory.Services.CreateAsyncScope();
            var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
            await rollout.TickAsync(); // Sent → UpdateTargetVersion/RequestId
            await rollout.CancelAsync(created.Id, "admin", UserRole.Admin);

            foreach (var h in seeded)
            {
                var after = await GetHostAsync(h.Id);
                Assert.Equal(HostUpdateStatus.Failed, after.UpdateStatus);
                Assert.Equal(ServerVersion, after.UpdateTargetVersion);
            }

            await RunAutoUpdateAsync();
            Assert.Empty(await ActiveAgentUpdatesAsync());

            // новый хост тоже не берём: версию уже отменяли администратором
            await AddHostAsync("au-new-" + Guid.NewGuid().ToString("N")[..4], OldAgent, "rpm");
            await RunAutoUpdateAsync();
            Assert.Empty(await ActiveAgentUpdatesAsync());
        }
        finally
        {
            await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentAutoUpdateKey, "false");
        }
    }

    [Fact]
    public async Task Автообновление_после_неуспеха_без_отмены_новый_хост_берётся()
    {
        await ResetAsync();
        var seeded = await SeedAsync(2);
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentAutoUpdateKey, "true");
        try
        {
            await RunAutoUpdateAsync();
            var created = Assert.Single(await ActiveAgentUpdatesAsync());
            await using var scope = _factory.Services.CreateAsyncScope();
            var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
            await rollout.TickAsync();
            foreach (var h in seeded)
            {
                await SetUpdateResultAsync(h.Id, HostUpdateStatus.Failed, "InstallFailed");
            }

            await rollout.TickAsync();
            Assert.Equal(RolloutStatus.Paused, (await rollout.GetAsync(created.Id))!.Status);
            await rollout.CancelAsync(created.Id, "admin", UserRole.Admin);

            // после отмены авто на эту версию молчит — снимем отменённую выкатку из истории для сценария «только Failed»
            await using (var s = _factory.Services.CreateAsyncScope())
            {
                var db = s.ServiceProvider.GetRequiredService<MkFwDbContext>();
                var cancelled = await db.Rollouts.Where(r => r.Kind == RolloutKind.AgentUpdate).ToListAsync();
                db.Rollouts.RemoveRange(cancelled);
                await db.SaveChangesAsync();
            }

            await RunAutoUpdateAsync();
            Assert.Empty(await ActiveAgentUpdatesAsync()); // старые хосты Failed

            await AddHostAsync("au-ok-" + Guid.NewGuid().ToString("N")[..4], OldAgent, "rpm");
            await RunAutoUpdateAsync();
            Assert.Single(await ActiveAgentUpdatesAsync());
        }
        finally
        {
            await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentAutoUpdateKey, "false");
        }
    }

    [Fact]
    public async Task Пауза_и_отмена_probe_обновляет_Sent_поздним_RolledBack()
    {
        await ResetAsync();
        var hosts = await SeedAsync(2);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id, hosts[1].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();

        await SetUpdateResultAsync(hosts[0].Id, HostUpdateStatus.Failed, "HashMismatch");
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.Paused, (await rollout.GetAsync(id))!.Status);

        // второй пробный ещё Sent — после паузы приходит откат
        await SetUpdateResultAsync(
            hosts[1].Id,
            HostUpdateStatus.RolledBack,
            "NoContact",
            "Новая версия не вышла на связь за 10 мин — возвращена версия 0.13.0\n---\nguard.done: outcome=rollback_ok");
        await rollout.TickAsync();
        var afterPause = (await rollout.GetAsync(id))!;
        var row2 = afterPause.Hosts.Single(h => h.HostId == hosts[1].Id);
        Assert.Equal(RolloutHostStatus.RolledBack, row2.Status);
        Assert.DoesNotContain("guard.done", row2.Error ?? "", StringComparison.Ordinal);

        // отмена: Sent с поздним итогом тоже подхватывается
        await ResetAsync();
        hosts = await SeedAsync(1);
        id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var reqId = (await GetHostAsync(hosts[0].Id)).UpdateRequestId;
        Assert.NotNull(reqId);
        await rollout.CancelAsync(id, "admin", UserRole.Admin);
        Assert.Equal(RolloutHostStatus.Sent, (await rollout.GetAsync(id))!.Hosts[0].Status);

        // тик между отменой и итогом агента: закрытие самой отменой («Cancelled») — не итог, строка остаётся «Отправлено»
        await rollout.TickAsync();
        Assert.Equal(RolloutHostStatus.Sent, (await rollout.GetAsync(id))!.Hosts[0].Status);

        await using (var s = _factory.Services.CreateAsyncScope())
        {
            var results = s.ServiceProvider.GetRequiredService<AgentUpdateResultService>();
            await results.AcceptAsync(hosts[0].Id, new UpdateResultRequest
            {
                RequestId = reqId!.Value,
                FromVersion = OldAgent,
                ToVersion = ServerVersion,
                Status = "RolledBack",
                Reason = "NoContact",
                Detail = "Новая версия не вышла на связь за 10 мин — возвращена версия 0.13.0",
            }, default);
        }

        await rollout.TickAsync();
        var afterCancel = (await rollout.GetAsync(id))!;
        Assert.Equal(RolloutStatus.Cancelled, afterCancel.Status);
        Assert.Equal(RolloutHostStatus.RolledBack, afterCancel.Hosts[0].Status);
    }

    [Fact]
    public async Task Отмена_и_новая_выкатка_на_тот_же_хост_итог_не_попадает_в_строку_отменённой()
    {
        // аудит доделки MEDIUM-1: в RolloutHost нет RequestId — итог выкатки B не должен лечь в строку A
        await ResetAsync();
        var hosts = await SeedAsync(1);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var a = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await rollout.CancelAsync(a, "admin", UserRole.Admin);

        var b = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await SetUpdateResultAsync(hosts[0].Id, HostUpdateStatus.Installed);
        await rollout.TickAsync();

        var rowA = (await rollout.GetAsync(a))!.Hosts.Single();
        var rowB = (await rollout.GetAsync(b))!.Hosts.Single();
        Assert.Equal(RolloutHostStatus.Applied, rowB.Status);
        Assert.NotEqual(RolloutHostStatus.Applied, rowA.Status);
        Assert.Equal(RolloutHostStatus.Superseded, rowA.Status);
    }

    [Fact]
    public async Task Отмена_Sent_оставляет_RequestId_поздний_Installed_принимается()
    {
        await ResetAsync();
        var hosts = await SeedAsync(1);
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAgentUpdateAsync([hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();

        await using (var s2 = _factory.Services.CreateAsyncScope())
        {
            var db = s2.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.SingleAsync(h => h.Id == hosts[0].Id);
            host.UpdateStatus = HostUpdateStatus.Started;
            var rh = await db.RolloutHosts.SingleAsync(h => h.RolloutId == id && h.HostId == hosts[0].Id);
            rh.Status = RolloutHostStatus.Sent;
            await db.SaveChangesAsync();
        }

        var before = await GetHostAsync(hosts[0].Id);
        Assert.NotNull(before.UpdateRequestId);
        var reqId = before.UpdateRequestId!.Value;

        await rollout.CancelAsync(id, "admin", UserRole.Admin);
        var mid = await GetHostAsync(hosts[0].Id);
        Assert.Equal(HostUpdateStatus.Failed, mid.UpdateStatus);
        Assert.Equal("Cancelled", mid.UpdateReason);
        Assert.Equal(reqId, mid.UpdateRequestId); // не обнулён — поздний итог

        await using var s3 = _factory.Services.CreateAsyncScope();
        var results = s3.ServiceProvider.GetRequiredService<AgentUpdateResultService>();
        await results.AcceptAsync(hosts[0].Id, new UpdateResultRequest
        {
            RequestId = reqId,
            FromVersion = OldAgent,
            ToVersion = ServerVersion,
            Status = "Installed",
        }, default);

        var after = await GetHostAsync(hosts[0].Id);
        Assert.Equal(HostUpdateStatus.Installed, after.UpdateStatus);
        Assert.Equal(ServerVersion, after.AgentVersion);
    }

    // ───────── helpers ─────────

    private async Task RunAutoUpdateAsync()
    {
        var worker = new AgentAutoUpdateWorker(
            _factory.Services.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<AgentAutoUpdateWorker>.Instance);
        await worker.TryStartAsync(default);
    }

    private async Task<List<Rollout>> ActiveAgentUpdatesAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var active = RolloutDisplay.ActiveStatuses;
        return await db.Rollouts.AsNoTracking()
            .Where(r => r.Kind == RolloutKind.AgentUpdate && active.Contains(r.Status))
            .ToListAsync();
    }

    /// <summary>Чистый старт: отменить активные выкатки, снести историю AgentUpdate (иначе авто не стартует на ту же версию), хосты — «актуальные».</summary>
    private async Task ResetAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        foreach (var r in await rollout.ListAsync(activeOnly: true))
        {
            await rollout.CancelAsync(r.Id, "admin", UserRole.Admin);
        }

        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var updateIds = await db.Rollouts.Where(r => r.Kind == RolloutKind.AgentUpdate).Select(r => r.Id).ToListAsync();
        if (updateIds.Count > 0)
        {
            await db.RolloutHosts.Where(h => updateIds.Contains(h.RolloutId)).ExecuteDeleteAsync();
            await db.Rollouts.Where(r => updateIds.Contains(r.Id)).ExecuteDeleteAsync();
        }

        await db.Hosts.ExecuteUpdateAsync(s => s
            .SetProperty(h => h.AgentVersion, ServerVersion)
            .SetProperty(h => h.UpdateRequestId, (Guid?)null)
            .SetProperty(h => h.UpdateStatus, HostUpdateStatus.None)
            .SetProperty(h => h.UpdateTargetVersion, (string?)null)
            .SetProperty(h => h.UpdateAllowNoRollback, false));
    }

    private async Task<List<Host>> SeedAsync(int count)
    {
        var list = new List<Host>();
        var suffix = Guid.NewGuid().ToString("N")[..5];
        for (var i = 0; i < count; i++)
        {
            list.Add(await AddHostAsync($"su-{suffix}-{i:D2}", OldAgent, "rpm"));
        }

        return list.OrderBy(h => h.Hostname, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private async Task<Host> AddHostAsync(string name, string agentVersion, string? format, Action<Host>? tweak = null)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var h = new Host
        {
            Id = Guid.NewGuid(),
            MachineId = "m-" + name + Guid.NewGuid().ToString("N")[..6],
            Hostname = name,
            OsFamily = OsFamily.Linux,
            OsName = "Linux",
            OsVersion = "1",
            IpAddresses = "[\"10.0.0.8\"]",
            AgentVersion = agentVersion,
            PackageFormat = format,
            EnrolledAtUtc = DateTimeOffset.UtcNow,
            LastSeenAtUtc = DateTimeOffset.UtcNow,
            Mode = HostMode.MonitorOnly,
            InboundDefault = InboundDefault.AsIs,
        };
        tweak?.Invoke(h);
        db.Hosts.Add(h);
        await db.SaveChangesAsync();
        return h;
    }

    private async Task<Host> GetHostAsync(Guid id)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking()
            .SingleAsync(h => h.Id == id);
    }

    /// <summary>Имитация итога на стороне сервера (как делает AgentUpdateResultService/PollService).</summary>
    private async Task SetUpdateResultAsync(
        Guid hostId,
        HostUpdateStatus status,
        string? reason = null,
        string? detail = null,
        string? agentVersion = null)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var h = await db.Hosts.SingleAsync(x => x.Id == hostId);
        h.UpdateStatus = status;
        h.UpdateReason = reason;
        h.UpdateDetail = detail;
        h.UpdateFinishedAtUtc = DateTimeOffset.UtcNow;
        if (agentVersion is not null)
        {
            h.AgentVersion = agentVersion;
        }

        await db.SaveChangesAsync();
    }

    private async Task SetSentAtAsync(Guid rolloutId, DateTimeOffset sentAt)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        foreach (var rh in await db.RolloutHosts.Where(h => h.RolloutId == rolloutId && h.Status == RolloutHostStatus.Sent).ToListAsync())
        {
            rh.SentAtUtc = sentAt;
        }

        await db.SaveChangesAsync();
    }
}
