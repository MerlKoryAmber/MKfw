using System.Threading;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Ui;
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
    public void Policy_hash_ignores_name_includes_netobject_value()
    {
        var svcId = Guid.NewGuid();
        var policy = new Policy
        {
            Id = Guid.NewGuid(),
            Name = "A",
            Description = "d",
            Version = 1,
            Enabled = true,
            InboundDefault = InboundDefault.DenyOwnSubnet,
            Rules =
            [
                new PolicyRule
                {
                    Id = Guid.NewGuid(),
                    Order = 0,
                    Direction = HostRuleDirection.In,
                    Action = HostRuleAction.Allow,
                    Protocol = HostRuleProtocol.Tcp,
                    Ports = "",
                    ServiceObjectId = svcId,
                    Enabled = true,
                },
            ],
            Assignments = [new PolicyAssignment { HostGroupId = Guid.NewGuid(), Enabled = true }],
        };
        var objects = new Dictionary<Guid, NetObject>
        {
            [svcId] = new NetObject { Id = svcId, Name = "web", Kind = NetObjectKind.Service, Value = "tcp:443" },
        };
        var h1 = RolloutPlanner.ComputePolicyHash(policy, objects);
        policy.Name = "B";
        policy.Description = "other";
        policy.Version = 99;
        policy.Rules[0].Comment = "только комментарий";
        var h2 = RolloutPlanner.ComputePolicyHash(policy, objects);
        Assert.Equal(h1, h2);

        objects[svcId] = new NetObject { Id = svcId, Name = "web", Kind = NetObjectKind.Service, Value = "tcp:80" };
        var h3 = RolloutPlanner.ComputePolicyHash(policy, objects);
        Assert.NotEqual(h1, h3);
    }

    [Fact]
    public async Task Pilots_applied_wait_approval_batches_not_sent()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 4, batchSize: 2);
        var pilots = hosts.Take(2).Select(h => h.Id).ToList();
        var id = await rollout.StartAsync(policyId, pilots, 2, "admin", UserRole.Admin);
        await rollout.TickAsync();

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
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.WaitingApproval, (await rollout.GetAsync(id))!.Status);

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Running, d!.Status);
        Assert.Contains(d.Hosts, h => h.Stage == 1 && h.Status == RolloutHostStatus.Sent);
    }

    [Fact]
    public async Task Rejected_pauses_continue_skips_failed_and_waits_pilots_gate()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkRejectedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Paused, d!.Status);
        Assert.Equal(RolloutHostStatus.Failed, d.Hosts.Single(h => h.HostId == hosts[0].Id).Status);
        Assert.DoesNotContain("Rejected", d.PauseReason ?? "", StringComparison.Ordinal);

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        d = await rollout.GetAsync(id);
        Assert.Equal(RolloutHostStatus.Skipped, d!.Hosts.Single(h => h.HostId == hosts[0].Id).Status);
        // Шлюз: ни один пробный Applied → снова ожидание, порции не ушли.
        Assert.Equal(RolloutStatus.WaitingApproval, d.Status);
        Assert.Contains("ни один пробный", d.PauseReason ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
    }

    [Fact]
    public async Task RolledBack_pauses()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkStatusAsync(db, hosts[0].Id, ApplyStatus.RolledBack);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.Paused, (await rollout.GetAsync(id))!.Status);
        Assert.Equal(RolloutHostStatus.Failed, (await rollout.GetAsync(id))!.Hosts[0].Status);
        Assert.DoesNotContain("RolledBack", (await rollout.GetAsync(id))!.Hosts[0].Error ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public async Task Retry_failed_resends()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var before = (await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == hosts[0].Id)).DesiredVersion;
        await MarkRejectedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.RetryFailedAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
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
        await rollout.TickAsync();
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
        await rollout.TickAsync();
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
    public async Task Policy_rule_change_pauses_before_next_send()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, _, policyId, hosts) = await SeedAsync(scope, count: 3, batchSize: 2);
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 2, "admin", UserRole.Admin);
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.WaitingApproval, (await rollout.GetAsync(id))!.Status);

        var rule = await db.PolicyRules.AsNoTracking().FirstAsync(r => r.PolicyId == policyId);
        await policies.UpdateRuleAsync(policyId, rule.Id, new HostRuleDraft
        {
            Order = rule.Order,
            Direction = RuleDirection.In,
            Action = RuleAction.Allow,
            Protocol = RuleProtocol.Tcp,
            Ports = "9443",
            Enabled = true,
        }, "admin", UserRole.Admin);

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Paused, d!.Status);
        Assert.Contains("Политика изменена", d.PauseReason ?? "", StringComparison.Ordinal);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
    }

    [Fact]
    public async Task NetObject_value_change_pauses()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var objects = scope.ServiceProvider.GetRequiredService<NetObjectService>();
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5/32", "admin", UserRole.Admin);

        var suffix = Guid.NewGuid().ToString("N")[..6];
        var host = await AddHostAsync(db, $"r5c-no-{suffix}", OsFamily.Linux);
        host.Mode = HostMode.Enforce;
        host.LastSeenAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync();

        var obj = await objects.CreateAsync(
            "svc-" + suffix, NetObjectKind.Service, "tcp:8443", null, "admin", UserRole.Admin);
        var g = await groups.CreateAsync(
            new HostGroupDraft("G-" + suffix, null, 0, null, null, null, null, null, [host.Id], []),
            "admin", UserRole.Admin);
        var p = await policies.CreateAsync("P-" + suffix, null, null, "admin", UserRole.Admin);
        await policies.AddRuleAsync(p.Id, new HostRuleDraft
        {
            Order = 0,
            Direction = RuleDirection.In,
            Action = RuleAction.Allow,
            Protocol = RuleProtocol.Tcp,
            ServiceObjectId = obj.Id,
            Enabled = true,
        }, "admin", UserRole.Admin);
        await policies.SetAssignmentsAsync(p.Id, [(g.Id, true)], "admin", UserRole.Admin);

        var id = await rollout.StartAsync(p.Id, [host.Id], 20, "admin", UserRole.Admin);
        await objects.UpdateAsync(obj.Id, "svc-" + suffix, "tcp:9443", null, "admin", UserRole.Admin);
        await rollout.TickAsync(); // Queued → оценка хеша → пауза (отправки нет)
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Paused, d!.Status);
        Assert.Contains("Политика изменена", d.PauseReason ?? "", StringComparison.Ordinal);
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
        await rollout.TickAsync();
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
            await rollout.TickAsync();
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

    [Fact]
    public async Task Candidates_all_offline_no_default_pilots()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, _, policyId, _) = await SeedAsync(scope, count: 2, batchSize: 20, onlineCount: 0);
        var cands = await rollout.GetCandidatesAsync(policyId);
        Assert.Equal(2, cands.Count);
        Assert.DoesNotContain(cands, c => c.DefaultPilot);
    }

    // --- Раунд 2 ---

    [Fact]
    public async Task Fresh_scope_sees_status_written_by_other_context()
    {
        // Один scope как цепь Blazor: Start → (фон в другом scope) → Continue в том же scope.
        await using var scopeA = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scopeA, count: 2, batchSize: 20);
        var hostId = hosts[0].Id;
        var rolloutId = await rollout.StartAsync(policyId, [hostId], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var tracked = await db.Rollouts.FirstAsync(r => r.Id == rolloutId);
        Assert.Equal(RolloutStatus.Running, tracked.Status);

        await using (var scopeB = _factory.Services.CreateAsyncScope())
        {
            var dbB = scopeB.ServiceProvider.GetRequiredService<MkFwDbContext>();
            await MarkAppliedAsync(dbB, hostId);
            var progressor = scopeB.ServiceProvider.GetRequiredService<RolloutProgressor>();
            await progressor.TickOneAsync(rolloutId);
            Assert.Equal(RolloutStatus.WaitingApproval,
                (await dbB.Rollouts.AsNoTracking().FirstAsync(r => r.Id == rolloutId)).Status);
        }

        // Continue из первого scope: сервис открывает свежую область — не смотрит на устаревший трекер.
        await rollout.ContinueAsync(rolloutId, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var d = await rollout.GetAsync(rolloutId);
        Assert.NotEqual(RolloutStatus.WaitingApproval, d!.Status);
    }

    [Fact]
    public async Task Cancel_leaves_sent_hosts_as_sent()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, _, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var d0 = await rollout.GetAsync(id);
        Assert.Equal(RolloutHostStatus.Sent, d0!.Hosts.Single(h => h.HostId == hosts[0].Id).Status);

        await rollout.CancelAsync(id, "admin", UserRole.Admin);
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Cancelled, d!.Status);
        var sent = d.Hosts.Single(h => h.HostId == hosts[0].Id);
        Assert.Equal(RolloutHostStatus.Sent, sent.Status);
        Assert.Contains("отмена после отправки", sent.Error ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Equal(RolloutHostStatus.Skipped, d.Hosts.Single(h => h.HostId == hosts[1].Id).Status);
    }

    [Fact]
    public async Task Parallel_ticks_send_host_once()
    {
        // Порция из нескольких хостов: два тика параллельно — каждый хост ровно 1 раз, нет Sent/0.
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 4, batchSize: 20);
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.ContinueAsync(id, "admin", UserRole.Admin);

        db.ChangeTracker.Clear();
        var batchHosts = await db.RolloutHosts.Where(h => h.RolloutId == id && h.Stage > 0).ToListAsync();
        Assert.True(batchHosts.Count >= 3);
        foreach (var h in batchHosts)
        {
            h.Status = RolloutHostStatus.Queued;
            h.RequestedVersion = 0;
            h.SentAtUtc = null;
            h.FinishedAtUtc = null;
            h.Error = null;
        }

        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.Running;
        r.AfterPilotsApproved = true;
        await db.SaveChangesAsync();

        var batchHostIds = batchHosts.Where(h => h.HostId is not null).Select(h => h.HostId!.Value).ToList();
        var before = new Dictionary<Guid, int>();
        foreach (var hid in batchHostIds)
        {
            before[hid] = (await audit.QueryAsync(new AuditQuery
            {
                Action = AuditActions.HostApplyRequested,
                Target = hid.ToString("D"),
                MaxRows = 100,
            })).TotalCount;
        }

        var t1 = Task.Run(async () =>
        {
            await using var s = _factory.Services.CreateAsyncScope();
            await s.ServiceProvider.GetRequiredService<RolloutProgressor>().TickOneAsync(id);
        });
        var t2 = Task.Run(async () =>
        {
            await using var s = _factory.Services.CreateAsyncScope();
            await s.ServiceProvider.GetRequiredService<RolloutProgressor>().TickOneAsync(id);
        });
        await Task.WhenAll(t1, t2);

        foreach (var hid in batchHostIds)
        {
            var after = (await audit.QueryAsync(new AuditQuery
            {
                Action = AuditActions.HostApplyRequested,
                Target = hid.ToString("D"),
                MaxRows = 100,
            })).TotalCount;
            Assert.Equal(before[hid] + 1, after);
        }

        var rows = await db.RolloutHosts.AsNoTracking()
            .Where(h => h.RolloutId == id && h.Stage > 0)
            .ToListAsync();
        Assert.All(rows, h =>
        {
            Assert.Equal(RolloutHostStatus.Sent, h.Status);
            Assert.True(h.RequestedVersion > 0, $"Sent/0 на {h.HostName}");
        });
    }

    [Fact]
    public async Task Parallel_tick_and_cancel_no_send_after_cancel()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 3, batchSize: 20);
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.WaitingApproval, (await rollout.GetAsync(id))!.Status);
        await rollout.ContinueAsync(id, "admin", UserRole.Admin);

        db.ChangeTracker.Clear();
        var batchHosts = await db.RolloutHosts
            .Where(h => h.RolloutId == id && h.Stage > 0)
            .ToListAsync();
        foreach (var h in batchHosts)
        {
            h.Status = RolloutHostStatus.Queued;
            h.RequestedVersion = 0;
            h.SentAtUtc = null;
            h.FinishedAtUtc = null;
            h.Error = null;
        }

        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.Running;
        r.AfterPilotsApproved = true;
        await db.SaveChangesAsync();

        var batchHostIds = batchHosts.Where(h => h.HostId is not null).Select(h => h.HostId!.Value).ToList();
        var beforeTotal = 0;
        foreach (var hid in batchHostIds)
        {
            beforeTotal += (await audit.QueryAsync(new AuditQuery
            {
                Action = AuditActions.HostApplyRequested,
                Target = hid.ToString("D"),
                MaxRows = 100,
            })).TotalCount;
        }

        var firstSent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendsAfterCancel = 0;
        var cancelDoneFlag = 0;
        RolloutTestHooks.AfterHostSent = () =>
        {
            firstSent.TrySetResult();
            if (Volatile.Read(ref cancelDoneFlag) != 0)
            {
                Interlocked.Increment(ref sendsAfterCancel);
            }
        };
        // После первого хоста тик ждёт отмену (семафор свободен) — отмена вставляется между хостами.
        RolloutTestHooks.BeforeNextHost = () =>
        {
            if (!firstSent.Task.IsCompleted)
            {
                return;
            }

            cancelDone.Task.Wait(TimeSpan.FromSeconds(30));
        };

        try
        {
            var tick = Task.Run(async () =>
            {
                await using var s = _factory.Services.CreateAsyncScope();
                await s.ServiceProvider.GetRequiredService<RolloutProgressor>().TickOneAsync(id);
            });
            await firstSent.Task.WaitAsync(TimeSpan.FromSeconds(30));
            await using (var s = _factory.Services.CreateAsyncScope())
            {
                await s.ServiceProvider.GetRequiredService<RolloutService>()
                    .CancelAsync(id, "admin", UserRole.Admin);
            }

            Volatile.Write(ref cancelDoneFlag, 1);
            cancelDone.TrySetResult();
            await tick;

            var d = await rollout.GetAsync(id);
            Assert.Equal(RolloutStatus.Cancelled, d!.Status);
            var afterTotal = 0;
            foreach (var hid in batchHostIds)
            {
                afterTotal += (await audit.QueryAsync(new AuditQuery
                {
                    Action = AuditActions.HostApplyRequested,
                    Target = hid.ToString("D"),
                    MaxRows = 100,
                })).TotalCount;
            }

            var newSends = afterTotal - beforeTotal;
            Assert.True(newSends >= 1, $"ожидали ≥1 отправку до отмены, получили {newSends}");
            Assert.True(sendsAfterCancel <= 1,
                $"не больше 1 отправки после отмены, получили {sendsAfterCancel} (всего новых {newSends})");
        }
        finally
        {
            RolloutTestHooks.Reset();
        }
    }

    [Fact]
    public async Task Delete_revoked_host_that_was_in_rollout()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var hostName = hosts[0].Hostname;
        var hostId = hosts[0].Id;

        var host = await db.Hosts.FirstAsync(h => h.Id == hostId);
        host.IsRevoked = true;
        await db.SaveChangesAsync();

        var admin = scope.ServiceProvider.GetRequiredService<MkFw.Server.Agents.HostAdminService>();
        await admin.DeleteAsync(hostId, "admin", UserRole.Admin);

        Assert.Null(await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId));
        var rh = await db.RolloutHosts.AsNoTracking().FirstAsync(h => h.RolloutId == id);
        Assert.Null(rh.HostId);
        Assert.Equal(hostName, rh.HostName);

        var d = await rollout.GetAsync(id);
        Assert.Equal(hostName, d!.Hosts[0].Hostname);
    }

    [Fact]
    public async Task Monitor_only_during_sent_fails_not_timeout()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.RolloutHostTimeoutSecondsKey, "3600", "admin", UserRole.Admin);
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();

        var host = await db.Hosts.FirstAsync(h => h.Id == hosts[0].Id);
        var requested = (await db.RolloutHosts.FirstAsync(h => h.RolloutId == id)).RequestedVersion;
        // Сброс после Cleared мог бы дать ложный Applied по совпадению версии.
        host.Mode = HostMode.MonitorOnly;
        host.ApplyStatus = ApplyStatus.Cleared;
        host.DesiredHash = null;
        host.AppliedVersion = requested;
        await db.SaveChangesAsync();

        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutHostStatus.Failed, d!.Hosts[0].Status);
        Assert.Contains("наблюдения", d.Hosts[0].Error ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.NotEqual(RolloutHostStatus.Applied, d.Hosts[0].Status);
        Assert.NotEqual(RolloutHostStatus.TimedOut, d.Hosts[0].Status);
    }

    [Fact]
    public async Task Continue_from_pause_partial_pilots_returns_to_waiting()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 3, batchSize: 20);
        // Два пробных.
        var id = await rollout.StartAsync(policyId, [hosts[0].Id, hosts[1].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await MarkRejectedAsync(db, hosts[1].Id);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.Paused, (await rollout.GetAsync(id))!.Status);

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.WaitingApproval, d!.Status);
        Assert.Equal(RolloutHostStatus.Applied, d.Hosts.Single(h => h.HostId == hosts[0].Id).Status);
        Assert.Equal(RolloutHostStatus.Skipped, d.Hosts.Single(h => h.HostId == hosts[1].Id).Status);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
    }

    [Fact]
    public void Display_fallbacks_are_russian_not_enum_names()
    {
        Assert.DoesNotContain("Rejected", RolloutDisplay.ApplyStatusRu(ApplyStatus.Rejected), StringComparison.Ordinal);
        Assert.DoesNotContain("RolledBack", RolloutDisplay.ApplyStatusRu(ApplyStatus.RolledBack), StringComparison.Ordinal);
        Assert.Equal("отклонено агентом", RolloutDisplay.ApplyStatusRu(ApplyStatus.Rejected));
        Assert.Equal("откат", RolloutDisplay.ApplyStatusRu(ApplyStatus.RolledBack));
    }

    // --- Раунд 3 ---

    [Fact]
    public async Task Gate_ui_wait_timeout_returns_russian_busy()
    {
        var gate = new RolloutGate();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var holder = gate.RunAsync(_ => release.Task, CancellationToken.None);
        await Task.Delay(20);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            gate.RunAsync(_ => Task.CompletedTask, TimeSpan.FromMilliseconds(80), CancellationToken.None));
        Assert.Equal(RolloutGate.BusyMessage, ex.Message);
        release.SetResult();
        await holder;
    }

    [Fact]
    public async Task Sent_with_zero_requested_version_times_out()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.RolloutHostTimeoutSecondsKey, "60", "admin", UserRole.Admin);
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);

        db.ChangeTracker.Clear();
        var rh = await db.RolloutHosts.FirstAsync(h => h.RolloutId == id);
        rh.Status = RolloutHostStatus.Sent;
        rh.RequestedVersion = 0;
        rh.SentAtUtc = DateTimeOffset.UtcNow.AddMinutes(-30);
        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.Running;
        await db.SaveChangesAsync();

        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Paused, d!.Status);
        Assert.Equal(RolloutHostStatus.TimedOut, d.Hosts[0].Status);
        Assert.Contains("не зафиксирована", d.Hosts[0].Error ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Sent_host_deleted_finishes_not_hang()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 1, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();

        db.ChangeTracker.Clear();
        var rh = await db.RolloutHosts.FirstAsync(h => h.RolloutId == id);
        Assert.Equal(RolloutHostStatus.Sent, rh.Status);
        rh.HostId = null;
        await db.SaveChangesAsync();

        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutHostStatus.Failed, d!.Hosts[0].Status);
        Assert.Contains("удалён", d.Hosts[0].Error ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Equal(RolloutStatus.Paused, d.Status);
    }

    [Fact]
    public async Task No_apply_permission_pauses_with_message()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var op = "r5c-noperm-" + Guid.NewGuid().ToString("N")[..6];
        await users.CreateAsync("admin", UserRole.Admin, op, "Op", UserRole.Operator, "Passw0rd!");

        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, op, UserRole.Operator);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        Assert.Equal(RolloutStatus.WaitingApproval, (await rollout.GetAsync(id))!.Status);

        // Лишить права и автора, и LastActor.
        var opUser = await users.FindByLoginAsync(op) ?? throw new InvalidOperationException("op missing");
        await users.ChangeRoleAsync("admin", UserRole.Admin, opUser.Id, UserRole.ReadOnly);
        db.ChangeTracker.Clear();
        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.Running;
        r.AfterPilotsApproved = true;
        r.CreatedBy = op;
        r.LastActor = op;
        await db.SaveChangesAsync();

        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Paused, d!.Status);
        Assert.Contains("Нет пользователя с правом", d.PauseReason ?? "", StringComparison.Ordinal);
        Assert.All(d.Hosts.Where(h => h.Stage > 0), h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
    }

    [Fact]
    public async Task Monitor_only_in_groups_fails_not_skip()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.ContinueAsync(id, "admin", UserRole.Admin);

        // Порционный хост ещё Queued → перевести в MonitorOnly (в группах остаётся).
        db.ChangeTracker.Clear();
        foreach (var h in await db.RolloutHosts.Where(x => x.RolloutId == id && x.Stage > 0).ToListAsync())
        {
            h.Status = RolloutHostStatus.Queued;
            h.RequestedVersion = 0;
            h.SentAtUtc = null;
            h.FinishedAtUtc = null;
            h.Error = null;
        }

        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.Running;
        r.AfterPilotsApproved = true;
        var batchHost = await db.Hosts.FirstAsync(h => h.Id == hosts[1].Id);
        batchHost.Mode = HostMode.MonitorOnly;
        await db.SaveChangesAsync();

        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        var row = d!.Hosts.Single(h => h.HostId == hosts[1].Id);
        Assert.Equal(RolloutHostStatus.Failed, row.Status);
        Assert.Contains("наблюдение", row.Error ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Equal(RolloutStatus.Paused, d.Status);
    }

    [Fact]
    public async Task Cancel_mid_batch_of_five_stops_remaining()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 6, batchSize: 5);
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 5, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.ContinueAsync(id, "admin", UserRole.Admin);

        db.ChangeTracker.Clear();
        var batch = await db.RolloutHosts.Where(h => h.RolloutId == id && h.Stage == 1).ToListAsync();
        Assert.True(batch.Count >= 5);
        foreach (var h in batch)
        {
            h.Status = RolloutHostStatus.Queued;
            h.RequestedVersion = 0;
            h.SentAtUtc = null;
            h.FinishedAtUtc = null;
            h.Error = null;
        }

        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.Running;
        r.AfterPilotsApproved = true;
        await db.SaveChangesAsync();

        var batchIds = batch.Where(h => h.HostId is not null).Select(h => h.HostId!.Value).ToList();
        var beforeTotal = 0;
        foreach (var hid in batchIds)
        {
            beforeTotal += (await audit.QueryAsync(new AuditQuery
            {
                Action = AuditActions.HostApplyRequested,
                Target = hid.ToString("D"),
                MaxRows = 50,
            })).TotalCount;
        }

        var firstSent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendsAfterCancel = 0;
        var cancelDoneFlag = 0;
        RolloutTestHooks.AfterHostSent = () =>
        {
            firstSent.TrySetResult();
            if (Volatile.Read(ref cancelDoneFlag) != 0)
            {
                Interlocked.Increment(ref sendsAfterCancel);
            }
        };
        RolloutTestHooks.BeforeNextHost = () =>
        {
            if (!firstSent.Task.IsCompleted)
            {
                return;
            }

            cancelDone.Task.Wait(TimeSpan.FromSeconds(30));
        };

        try
        {
            var tick = Task.Run(async () =>
            {
                await using var s = _factory.Services.CreateAsyncScope();
                await s.ServiceProvider.GetRequiredService<RolloutProgressor>().TickOneAsync(id);
            });
            await firstSent.Task.WaitAsync(TimeSpan.FromSeconds(30));
            await using (var s = _factory.Services.CreateAsyncScope())
            {
                await s.ServiceProvider.GetRequiredService<RolloutService>()
                    .CancelAsync(id, "admin", UserRole.Admin);
            }

            Volatile.Write(ref cancelDoneFlag, 1);
            cancelDone.TrySetResult();
            await tick;

            var d = await rollout.GetAsync(id);
            Assert.Equal(RolloutStatus.Cancelled, d!.Status);
            Assert.Contains(d.Hosts.Where(h => h.Stage == 1), h => h.Status == RolloutHostStatus.Skipped);
            var afterTotal = 0;
            foreach (var hid in batchIds)
            {
                afterTotal += (await audit.QueryAsync(new AuditQuery
                {
                    Action = AuditActions.HostApplyRequested,
                    Target = hid.ToString("D"),
                    MaxRows = 50,
                })).TotalCount;
            }

            var newRequests = afterTotal - beforeTotal;
            Assert.True(newRequests >= 1, $"ожидали ≥1 до отмены, получили {newRequests}");
            Assert.True(sendsAfterCancel <= 1,
                $"не больше 1 отправки после отмены, получили {sendsAfterCancel} (всего новых {newRequests})");
            Assert.True(newRequests < batchIds.Count,
                $"ожидали отмену до полной порции, новых запросов: {newRequests} из {batchIds.Count}");
        }
        finally
        {
            RolloutTestHooks.Reset();
        }
    }

    [Fact]
    public async Task Continue_sends_as_last_actor_not_creator()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var op = "r5c-actor-" + Guid.NewGuid().ToString("N")[..6];
        await users.CreateAsync("admin", UserRole.Admin, op, "Op", UserRole.Operator, "Passw0rd!");

        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.ContinueAsync(id, op, UserRole.Operator);
        await rollout.TickAsync();

        var batchHostId = hosts[1].Id;
        var rows = await audit.QueryAsync(new AuditQuery
        {
            Action = AuditActions.HostApplyRequested,
            Target = batchHostId.ToString("D"),
            MaxRows = 20,
        });
        Assert.Contains(rows.Items, e => e.Actor == op);
        // После Continue отправки порции — от LastActor (op), не от CreatedBy (admin).
        Assert.Equal(op, rows.Items.OrderByDescending(e => e.TimeUtc).First().Actor);
        var d = await rollout.GetAsync(id);
        Assert.Contains(d!.Hosts, h => h.HostId == batchHostId && h.Status == RolloutHostStatus.Sent);
    }

    [Fact]
    public async Task Policy_comment_change_does_not_pause()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();

        db.ChangeTracker.Clear();
        var rule = await db.PolicyRules.FirstAsync(r => r.PolicyId == policyId);
        rule.Comment = "правка комментария " + Guid.NewGuid().ToString("N")[..4];
        await db.SaveChangesAsync();

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.NotEqual(RolloutStatus.Paused, d!.Status);
        Assert.DoesNotContain("Политика изменена", d.PauseReason ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public async Task Continue_after_batch_pause_does_not_reset_pilot_gate()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 3, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.ContinueAsync(id, "admin", UserRole.Admin);

        // Сбой на порции при уже одобренных пробных (пробный мог стать Skipped позже — не сбрасываем шлюз).
        db.ChangeTracker.Clear();
        var pilot = await db.RolloutHosts.FirstAsync(h => h.RolloutId == id && h.Stage == 0);
        pilot.Status = RolloutHostStatus.Skipped;
        pilot.Error = "симуляция";
        var batch = await db.RolloutHosts.Where(h => h.RolloutId == id && h.Stage > 0).ToListAsync();
        foreach (var h in batch)
        {
            h.Status = RolloutHostStatus.Queued;
            h.RequestedVersion = 0;
            h.SentAtUtc = null;
            h.Error = null;
        }

        batch[0].Status = RolloutHostStatus.Failed;
        batch[0].Error = "сбой порции";
        batch[0].FinishedAtUtc = DateTimeOffset.UtcNow;
        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.Paused;
        r.AfterPilotsApproved = true;
        r.PauseReason = "сбой порции";
        await db.SaveChangesAsync();

        await rollout.ContinueAsync(id, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.NotEqual(RolloutStatus.WaitingApproval, d!.Status);
        Assert.Null(d.PauseReason);
        Assert.DoesNotContain("ни один пробный", d.PauseReason ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Waiting_approval_still_probes_sent_pilot()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.RolloutHostTimeoutSecondsKey, "60", "admin", UserRole.Admin);
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);

        db.ChangeTracker.Clear();
        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.WaitingApproval;
        r.AfterPilotsApproved = false;
        var rh = await db.RolloutHosts.FirstAsync(h => h.RolloutId == id && h.Stage == 0);
        rh.Status = RolloutHostStatus.Sent;
        rh.RequestedVersion = Math.Max(1, rh.RequestedVersion);
        rh.SentAtUtc = DateTimeOffset.UtcNow.AddMinutes(-30);
        await db.SaveChangesAsync();

        await rollout.TickAsync();
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutHostStatus.TimedOut, d!.Hosts.Single(h => h.Stage == 0).Status);
        // R4: TimedOut/Failed пробного в WA → пауза с причиной.
        Assert.Equal(RolloutStatus.Paused, d.Status);
        Assert.False(string.IsNullOrWhiteSpace(d.PauseReason));
    }

    // --- Раунд 4 ---

    [Fact]
    public async Task Stale_tracked_revision_still_sends_all_hosts_no_sent_zero()
    {
        // Область U загрузила выкатку; другая — Revision++; Tick из U на порцию 12.
        await using var scopeU = _factory.Services.CreateAsyncScope();
        var (rollout, dbU, policyId, hosts) = await SeedAsync(scopeU, count: 13, batchSize: 12);
        var audit = scopeU.ServiceProvider.GetRequiredService<IAuditService>();
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 12, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(dbU, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.ContinueAsync(id, "admin", UserRole.Admin);

        dbU.ChangeTracker.Clear();
        var batch = await dbU.RolloutHosts.Where(h => h.RolloutId == id && h.Stage > 0).ToListAsync();
        Assert.Equal(12, batch.Count);
        foreach (var h in batch)
        {
            h.Status = RolloutHostStatus.Queued;
            h.RequestedVersion = 0;
            h.SentAtUtc = null;
            h.FinishedAtUtc = null;
            h.Error = null;
        }

        var rU = await dbU.Rollouts.Include(x => x.Hosts).FirstAsync(x => x.Id == id);
        rU.Status = RolloutStatus.Running;
        rU.AfterPilotsApproved = true;
        await dbU.SaveChangesAsync();

        // Держим устаревший трекер в U (как после ProbeAndPlan).
        _ = await dbU.Rollouts.Include(x => x.Hosts).FirstAsync(x => x.Id == id);

        await using (var scopeB = _factory.Services.CreateAsyncScope())
        {
            var dbB = scopeB.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var rB = await dbB.Rollouts.FirstAsync(x => x.Id == id);
            rB.Revision++;
            await dbB.SaveChangesAsync();
        }

        var batchIds = batch.Where(h => h.HostId is not null).Select(h => h.HostId!.Value).ToList();
        var before = 0;
        foreach (var hid in batchIds)
        {
            before += (await audit.QueryAsync(new AuditQuery
            {
                Action = AuditActions.HostApplyRequested,
                Target = hid.ToString("D"),
                MaxRows = 50,
            })).TotalCount;
        }

        var progressorU = scopeU.ServiceProvider.GetRequiredService<RolloutProgressor>();
        await progressorU.TickOneAsync(id);

        var after = 0;
        foreach (var hid in batchIds)
        {
            after += (await audit.QueryAsync(new AuditQuery
            {
                Action = AuditActions.HostApplyRequested,
                Target = hid.ToString("D"),
                MaxRows = 50,
            })).TotalCount;
        }

        Assert.Equal(12, after - before);
        var rows = await dbU.RolloutHosts.AsNoTracking()
            .Where(h => h.RolloutId == id && h.Stage > 0)
            .ToListAsync();
        Assert.DoesNotContain(rows, h => h.Status == RolloutHostStatus.Sent && h.RequestedVersion == 0);
        Assert.All(rows, h =>
        {
            Assert.Equal(RolloutHostStatus.Sent, h.Status);
            Assert.True(h.RequestedVersion > 0);
        });
    }

    [Fact]
    public async Task Pause_mid_batch_by_other_stops_remaining_queued()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 5, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();
        await rollout.ContinueAsync(id, "admin", UserRole.Admin);

        db.ChangeTracker.Clear();
        var batch = await db.RolloutHosts.Where(h => h.RolloutId == id && h.Stage > 0).ToListAsync();
        Assert.True(batch.Count >= 3);
        foreach (var h in batch)
        {
            h.Status = RolloutHostStatus.Queued;
            h.RequestedVersion = 0;
            h.SentAtUtc = null;
            h.FinishedAtUtc = null;
            h.Error = null;
        }

        var r = await db.Rollouts.FirstAsync(x => x.Id == id);
        r.Status = RolloutStatus.Running;
        r.AfterPilotsApproved = true;
        await db.SaveChangesAsync();

        var pausedOnce = 0;
        RolloutTestHooks.AfterHostSent = () =>
        {
            // Пауза синхронно после первого хоста — до захвата следующего (семафор ещё у тика).
            if (Interlocked.Exchange(ref pausedOnce, 1) != 0)
            {
                return;
            }

            using var pauseScope = _factory.Services.CreateScope();
            var dbP = pauseScope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            // ExecuteUpdate — без гонки Revision с TryBump текущего хоста.
            dbP.Rollouts.Where(x => x.Id == id && x.Status == RolloutStatus.Running)
                .ExecuteUpdate(s => s
                    .SetProperty(x => x.Status, RolloutStatus.Paused)
                    .SetProperty(x => x.PauseReason, "пауза из другого исполнителя"));
        };
        try
        {
            await using var tickScope = _factory.Services.CreateAsyncScope();
            await tickScope.ServiceProvider.GetRequiredService<RolloutProgressor>().TickOneAsync(id);

            var d = await rollout.GetAsync(id);
            Assert.Equal(RolloutStatus.Paused, d!.Status);
            var batchRows = d.Hosts.Where(h => h.Stage > 0).ToList();
            Assert.Contains(batchRows, h => h.Status == RolloutHostStatus.Queued);
            Assert.Contains(batchRows, h => h.Status == RolloutHostStatus.Sent);
            Assert.True(
                batchRows.Count(h => h.Status == RolloutHostStatus.Sent) < batchRows.Count,
                "после паузы другого исполнителя не все порционные ушли в Sent");
        }
        finally
        {
            RolloutTestHooks.Reset();
        }
    }

    [Fact]
    public async Task Start_returns_without_sending_batch()
    {
        // Кнопка сохраняет и возвращается; порцию шлёт фон/Tick, не запрос пользователя.
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, _, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        var d = await rollout.GetAsync(id);
        Assert.Equal(RolloutStatus.Running, d!.Status);
        Assert.All(d.Hosts, h => Assert.Equal(RolloutHostStatus.Queued, h.Status));
        Assert.All(d.Hosts, h => Assert.Equal(0, h.RequestedVersion));
    }

    [Fact]
    public async Task Poll_model_reflects_db_status_change_without_page_reload()
    {
        // bUnit не подключён: модель опроса страницы — после смены в БД Reload даёт новый статус и RenderGeneration.
        await using var scope = _factory.Services.CreateAsyncScope();
        var (rollout, db, policyId, hosts) = await SeedAsync(scope, count: 2, batchSize: 20);
        var id = await rollout.StartAsync(policyId, [hosts[0].Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        await MarkAppliedAsync(db, hosts[0].Id);
        await rollout.TickAsync();

        var model = new RolloutDetailPollModel();
        await model.ReloadAsync(id, rid => rollout.GetAsync(rid));
        Assert.NotNull(model.Detail);
        Assert.Equal(RolloutStatus.WaitingApproval, model.Detail!.Status);
        Assert.Equal(RolloutDisplay.StatusRu(RolloutStatus.WaitingApproval), model.Detail.StatusRu);
        Assert.Equal(1, model.Detail.HostApplied);
        Assert.True(model.ShouldContinuePolling);
        var gen = model.RenderGeneration;

        db.ChangeTracker.Clear();
        var row = await db.Rollouts.Include(r => r.Hosts).FirstAsync(r => r.Id == id);
        row.Status = RolloutStatus.Completed;
        row.FinishedAtUtc = DateTimeOffset.UtcNow;
        row.PauseReason = null;
        foreach (var h in row.Hosts)
        {
            h.Status = RolloutHostStatus.Applied;
            h.FinishedAtUtc ??= DateTimeOffset.UtcNow;
        }

        await db.SaveChangesAsync();

        await model.ReloadAsync(id, rid => rollout.GetAsync(rid));
        Assert.Equal(RolloutStatus.Completed, model.Detail!.Status);
        Assert.Equal("Завершена", model.Detail.StatusRu);
        Assert.Equal(2, model.Detail.HostApplied);
        Assert.False(model.ShouldContinuePolling);
        Assert.True(model.RenderGeneration > gen, "Reload обязан поднять RenderGeneration → StateHasChanged");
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
        // Start/Tick пишут в другой scope — сбросить трекер, иначе DesiredVersion устареет.
        db.ChangeTracker.Clear();
        var h = await db.Hosts.FirstAsync(x => x.Id == hostId);
        h.AppliedVersion = h.DesiredVersion;
        h.ApplyStatus = ApplyStatus.Applied;
        h.ApplyError = null;
        if (string.IsNullOrEmpty(h.DesiredHash))
        {
            h.DesiredHash = "testhash";
        }

        await db.SaveChangesAsync();
    }

    private static async Task MarkRejectedAsync(MkFwDbContext db, Guid hostId) =>
        await MarkStatusAsync(db, hostId, ApplyStatus.Rejected);

    private static async Task MarkStatusAsync(MkFwDbContext db, Guid hostId, ApplyStatus status)
    {
        db.ChangeTracker.Clear();
        var h = await db.Hosts.FirstAsync(x => x.Id == hostId);
        h.ApplyStatus = status;
        h.ApplyError = RolloutDisplay.ApplyStatusRu(status);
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
            AgentVersion = "0.9.1",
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
