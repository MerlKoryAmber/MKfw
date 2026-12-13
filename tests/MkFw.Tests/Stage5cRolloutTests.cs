using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

[Collection("Stage5c")]
public class Stage5cRolloutTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public Stage5cRolloutTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public void Planner_default_pilots_online_only_max_two()
    {
        var hosts = new List<(Guid, string, bool)>
        {
            (Guid.NewGuid(), "c-off", false),
            (Guid.NewGuid(), "a-on", true),
            (Guid.NewGuid(), "b-on", true),
            (Guid.NewGuid(), "d-on", true),
        };
        var pilots = RolloutPlanner.SelectDefaultPilots(hosts);
        Assert.Equal(2, pilots.Count);
        Assert.Equal(hosts[1].Item1, pilots[0]); // a-on
        Assert.Equal(hosts[2].Item1, pilots[1]); // b-on
    }

    [Fact]
    public void Planner_stages_order_and_batches()
    {
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        var c = Guid.NewGuid();
        var d = Guid.NewGuid();
        var e = Guid.NewGuid();
        var all = new List<(Guid, string)>
        {
            (e, "e"), (a, "a"), (c, "c"), (b, "b"), (d, "d"),
        };
        var stages = RolloutPlanner.BuildStages(all, new HashSet<Guid> { c, a }, batchSize: 2);
        Assert.Equal(5, stages.Count);
        Assert.Equal((a, 0), stages[0]);
        Assert.Equal((c, 0), stages[1]);
        Assert.Equal((b, 1), stages[2]);
        Assert.Equal((d, 1), stages[3]);
        Assert.Equal((e, 2), stages[4]);
        Assert.Equal(2, RolloutPlanner.CountBatchStages(5, 2, 2));
    }

    [Fact]
    public async Task Pilots_applied_wait_approval_batches_not_sent()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 4, batchSize: 2);
        var pilots = hosts.Take(2).Select(h => h.Id).ToList();
        var id = await rollout.StartAsync(policyId, pilots, 2, "admin", UserRole.Admin);

        foreach (var h in hosts.Take(2))
        {
            await MarkAppliedAsync(db, h.Id);
        }

        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.NotNull(d);
        Assert.Equal(RolloutStatus.WaitingApproval, d!.Status);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
        Assert.All(d.Hosts.Where(h => h.Stage == 0), h => Assert.Equal(RolloutHostStatus.Applied, h.Status));
    }

    [Fact]
    public async Task Continue_after_pilots_sends_next_batch()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 3, batchSize: 2);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 2, "admin", UserRole.Admin);
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.WaitingApproval, (await rollout.GetAsync(id))!.Status);

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Running, d!.Status);
        Assert.Contains(d.Hosts, h => h.Stage == 1 && h.Status == RolloutHostStatus.Sent);
    }

    [Fact]
    public async Task Rejected_pauses_continue_skips_failed()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await MarkRejectedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Paused, d!.Status);
        Assert.Equal(RolloutHostStatus.Failed, d.Hosts.Single(h => h.HostId == hosts[0].Id).Status);

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        d = await rollout.GetAsync(id);
        Assert.Equal(RolloutHostStatus.Skipped, d!.Hosts.Single(h => h.HostId == hosts[0].Id).Status);
    }

    [Fact]
    public async Task RolledBack_pauses()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await MarkStatusAsync(db, hosts[0].Id, ApplyStatus.RolledBack);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.Paused, (await rollout.GetAsync(id))!.Status);
        Assert.Equal(RolloutHostStatus.Failed, (await rollout.GetAsync(id))!.Hosts[0].Status);
    }

    [Fact]
    public async Task Retry_failed_resends()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        var before = (await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == hosts[0].Id)).DesiredVersion;
        await MarkRejectedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.RetryFailedAsync(id, "admin", UserRole.Admin);
        var after = await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == hosts[0].Id);
        Assert.True(after.DesiredVersion > before);
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Running, d!.Status);
        Assert.Equal(RolloutHostStatus.Sent, d.Hosts[0].Status);
    }

    [Fact]
    public async Task Timeout_pauses()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.RolloutHostTimeoutSecondsKey, "60", "admin", UserRole.Admin);
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        var rh = await db.RolloutHosts.FirstAsync(h => h.RolloutId == id);
        rh.SentAtUtc = DateTimeOffset.UtcNow.AddMinutes(-30);
        await db.SaveChangesAsync();
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Paused, d!.Status);
        Assert.Equal(RolloutHostStatus.TimedOut, d.Hosts[0].Status);
    }

    [Fact]
    public async Task Superseded_when_desired_moves_ahead()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        var host = await db.Hosts.FirstAsync(h => h.Id == hosts[0].Id);
        var requested = (await db.RolloutHosts.FirstAsync(h => h.RolloutId == id)).RequestedVersion;
        host.DesiredVersion = requested + 1;
        host.ApplyStatus = ApplyStatus.Pending;
        await db.SaveChangesAsync();
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutHostStatus.Superseded, d!.Hosts[0].Status);
        Assert.NotEqual(RolloutStatus.Paused, d.Status);
    }

    [Fact]
    public async Task Conflict_host_in_other_active_rollout()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, _, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rollout.StartAsync(policyId, [hosts[1].Id], 20, "admin", UserRole.Admin));
        Assert.Contains("активной выкатке", ex.Message, StringComparison.Ordinal);
        Assert.Contains(hosts[0].Hostname, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Policy_change_pauses_before_next_send()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, _, policyId, hosts) = await SeedAsync(scope, count: 3, batchSize: 2);
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 2, "admin", UserRole.Admin);
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.WaitingApproval, (await rollout.GetAsync(id))!.Status);

        await policies.UpdateAsync(policyId, "changed-" + Guid.NewGuid().ToString("N")[..6], null, null, true, "admin", UserRole.Admin);
        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Paused, d!.Status);
        Assert.Contains("Политика изменена", d.PauseReason ?? "", StringComparison.Ordinal);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
    }

    [Fact]
    public async Task ReadOnly_and_Auditor_cannot_start_or_continue()
    {
        await AuthTestHelper.EnsureReadOnlyUserAsync(_factory);
        await EnsureAuditorAsync();
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            rollout.StartAsync(policyId, [hosts[0].Id], 20, "reader", UserRole.ReadOnly));
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            rollout.StartAsync(policyId, [hosts[0].Id], 20, "auditor", UserRole.Auditor));

        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            rollout.ContinueAsync(id, "reader", UserRole.ReadOnly));
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            rollout.ContinueAsync(id, "auditor", UserRole.Auditor));
    }

    [Fact]
    public async Task Restart_tick_continues_from_db()
    {
        Guid rolloutId;
        Guid hostId;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
            hostId = hosts[0].Id;
            rolloutId = await rollout.StartAsync(policyId, [hostId], 20, "admin", UserRole.Admin);
            await MarkAppliedAsync(db, hostId);
        }

        await using (var scope2 = _factory.Services.CreateAsyncScope())
        {
            var progressor = scope2.ServiceProvider.GetRequiredService<RolloutProgressor>();
            await progressor.TickAllAsync();
            var rollout = scope2.ServiceProvider.GetRequiredService<RolloutService>();
            var d = await rollout.GetAsync(rolloutId);
            Assert.Equal(RolloutStatus.Completed, d!.Status);
            Assert.Equal(RolloutHostStatus.Applied, d.Hosts[0].Status);
        }
    }

    [Fact]
    public async Task Candidates_default_pilots_mark_online()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 3, batchSize: 20, onlineCount: 1);
        var cands = await rollout.GetCandidatesAsync(policyId);
        Assert.Equal(3, cands.Count);
        Assert.Equal(1, cands.Count(c => c.DefaultPilot));
        Assert.True(cands.Single(c => c.DefaultPilot).Online);
        Assert.All(cands.Where(c => !c.Online), c => Assert.False(c.DefaultPilot));
        _ = db;
        _ = hosts;
    }

    private async Task EnsureAuditorAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        if (await users.FindByLoginAsync("auditor") is null)
        {
            await users.CreateAsync("admin", UserRole.Admin, "auditor", "Аудитор", UserRole.Auditor, "auditor1");
        }
    }

    private async Task<(RolloutService Rollout, MkFwDbContext Db, Guid PolicyId, List<Host> Hosts)> SeedAsync(
        IServiceScope scope,
        int count,
        int batchSize,
        int? onlineCount = null)
    {
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();

        await settings.SetAsync(SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5/32", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.RolloutBatchSizeKey, batchSize.ToString(), "admin", UserRole.Admin);

        var suffix = Guid.NewGuid().ToString("N")[..6];
        var hosts = new List<Host>();
        var online = onlineCount ?? count;
        for (var i = 0; i < count; i++)
        {
            var h = await AddHostAsync(db, $"r5c-{suffix}-{i:D2}", OsFamily.Linux);
            h.Mode = HostMode.Enforce;
            h.LastSeenAtUtc = i < online ? DateTimeOffset.UtcNow : DateTimeOffset.UtcNow.AddDays(-2);
            hosts.Add(h);
        }

        await db.SaveChangesAsync();

        var g = await groups.CreateAsync(
            new HostGroupDraft("G-" + suffix, null, 0, null, null, null, null, null, hosts.Select(h => h.Id).ToList(), []),
            "admin", UserRole.Admin);
        var p = await policies.CreateAsync("P-" + suffix, null, null, "admin", UserRole.Admin);
        await policies.AddRuleAsync(p.Id, new HostRuleDraft
        {
            Order = 0,
            Direction = RuleDirection.In,
            Action = RuleAction.Allow,
            Protocol = RuleProtocol.Tcp,
            Ports = "8443",
            Enabled = true,
        }, "admin", UserRole.Admin);
        await policies.SetAssignmentsAsync(p.Id, [(g.Id, true)], "admin", UserRole.Admin);
        return (rollout, db, p.Id, hosts.OrderBy(h => h.Hostname).ToList());
    }

    private static async Task MarkAppliedAsync(MkFwDbContext db, Guid hostId)
    {
        var h = await db.Hosts.FirstAsync(x => x.Id == hostId);
        h.AppliedVersion = h.DesiredVersion;
        h.ApplyStatus = ApplyStatus.Applied;
        h.ApplyError = null;
        await db.SaveChangesAsync();
    }

    private static async Task MarkRejectedAsync(MkFwDbContext db, Guid hostId) =>
        await MarkStatusAsync(db, hostId, ApplyStatus.Rejected);

    private static async Task MarkStatusAsync(MkFwDbContext db, Guid hostId, ApplyStatus status)
    {
        var h = await db.Hosts.FirstAsync(x => x.Id == hostId);
        h.ApplyStatus = status;
        h.ApplyError = status.ToString();
        await db.SaveChangesAsync();
    }

    private static async Task<Host> AddHostAsync(MkFwDbContext db, string name, OsFamily os)
    {
        var h = new Host
        {
            Id = Guid.NewGuid(),
            MachineId = "m-" + name + Guid.NewGuid().ToString("N")[..6],
            Hostname = name,
            OsFamily = os,
            OsName = os.ToString(),
            OsVersion = "1",
            IpAddresses = "[\"10.0.0.8\"]",
            AgentVersion = "0.9.0",
            EnrolledAtUtc = DateTimeOffset.UtcNow,
            LastSeenAtUtc = DateTimeOffset.UtcNow,
            Mode = HostMode.MonitorOnly,
            InboundDefault = InboundDefault.AsIs,
        };
        db.Hosts.Add(h);
        await db.SaveChangesAsync();
        return h;
    }
}
