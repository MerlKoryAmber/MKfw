using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

[Collection("Stage5a")]
public class Stage5aPoliciesTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public Stage5aPoliciesTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Membership_static_tag_os_and_multi_group()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var effective = scope.ServiceProvider.GetRequiredService<EffectiveHostConfigService>();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var tags = scope.ServiceProvider.GetRequiredService<HostTagService>();

        var linux = await AddHostAsync(db, "linux-a", OsFamily.Linux);
        var win = await AddHostAsync(db, "win-a", OsFamily.Windows);
        await tags.AddAsync(linux.Id, "Web", "admin", UserRole.Admin);

        var gStatic = await groups.CreateAsync(
            new HostGroupDraft("StaticOnly-"+Guid.NewGuid().ToString("N")[..6], null, 0, null, null, null, null, null, [linux.Id], []),
            "admin", UserRole.Admin);
        var gTag = await groups.CreateAsync(
            new HostGroupDraft("ByTag-"+Guid.NewGuid().ToString("N")[..6], null, 1, null, null, null, null, null, [], ["web"]),
            "admin", UserRole.Admin);
        var gOs = await groups.CreateAsync(
            new HostGroupDraft("AllWindows-"+Guid.NewGuid().ToString("N")[..6], null, 2, OsFamily.Windows, null, null, null, null, [], []),
            "admin", UserRole.Admin);

        var cfgL = await effective.ResolveAsync(linux.Id);
        Assert.Contains(cfgL.Groups, g => g.GroupId == gStatic.Id && g.ReasonsRu.Contains("вручную"));
        Assert.Contains(cfgL.Groups, g => g.GroupId == gTag.Id && g.ReasonsRu.Any(r => r.StartsWith("тег", StringComparison.Ordinal)));
        Assert.DoesNotContain(cfgL.Groups, g => g.GroupId == gOs.Id);

        var cfgW = await effective.ResolveAsync(win.Id);
        Assert.Contains(cfgW.Groups, g => g.GroupId == gOs.Id);
        Assert.DoesNotContain(cfgW.Groups, g => g.GroupId == gStatic.Id);
    }

    [Fact]
    public async Task Override_priority_host_then_groups_then_global_with_source()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var effective = scope.ServiceProvider.GetRequiredService<EffectiveHostConfigService>();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        var host = await AddHostAsync(db, "prio-host", OsFamily.Linux);
        host.ModeInherited = true;
        host.InboundDefaultInherited = true;
        host.NetStatsOverride = NetStatsOverride.Inherit;
        await db.SaveChangesAsync();

        await groups.CreateAsync(
            new HostGroupDraft("Low-"+Guid.NewGuid().ToString("N")[..6], null, 10, null, HostMode.Enforce, InboundDefault.DenyOwnSubnet,
                NetStatsOverride.Disabled, false, [host.Id], []),
            "admin", UserRole.Admin);
        await groups.CreateAsync(
            new HostGroupDraft("High-"+Guid.NewGuid().ToString("N")[..6], null, 0, null, HostMode.MonitorOnly, InboundDefault.DenyEverywhere,
                NetStatsOverride.Enabled, true, [host.Id], []),
            "admin", UserRole.Admin);

        var cfg = await effective.ResolveAsync(host.Id);
        Assert.Equal(HostMode.MonitorOnly, cfg.Mode);
        Assert.Contains("High", cfg.ModeSourceRu, StringComparison.Ordinal);
        Assert.Equal(InboundDefault.DenyEverywhere, cfg.InboundDefault);
        Assert.True(cfg.NetStatsEnabled);
        Assert.True(cfg.HostRulesEnabled);

        // хост перекрывает группу
        host = await db.Hosts.FirstAsync(h => h.Id == host.Id);
        host.ModeInherited = false;
        host.Mode = HostMode.Enforce;
        host.NetStatsOverride = NetStatsOverride.Disabled;
        await db.SaveChangesAsync();
        cfg = await effective.ResolveAsync(host.Id);
        Assert.Equal(HostMode.Enforce, cfg.Mode);
        Assert.Equal("задано на хосте", cfg.ModeSourceRu);
        Assert.False(cfg.NetStatsEnabled);
        Assert.Equal("задано на хосте", cfg.NetStatsSourceRu);

        await settings.SetAsync(SettingRegistry.PolicyHostRulesEnabledKey, "false", "admin", UserRole.Admin);
        // группы с HostRulesEnabled заданы — глобальный не влияет, пока верхняя группа задаёт
        cfg = await effective.ResolveAsync(host.Id);
        Assert.True(cfg.HostRulesEnabled); // из High
    }

    [Fact]
    public async Task Inbound_from_policies_picks_strictest()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var effective = scope.ServiceProvider.GetRequiredService<EffectiveHostConfigService>();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();

        var host = await AddHostAsync(db, "inbound-pol", OsFamily.Linux);
        host.InboundDefaultInherited = true;
        await db.SaveChangesAsync();

        var g = await groups.CreateAsync(
            new HostGroupDraft("GIn-"+Guid.NewGuid().ToString("N")[..6], null, 0, OsFamily.Linux, null, null, null, null, [host.Id], []),
            "admin", UserRole.Admin);
        var soft = await policies.CreateAsync("Soft", null, InboundDefault.AsIs, "admin", UserRole.Admin);
        var hard = await policies.CreateAsync("Hard", null, InboundDefault.DenyEverywhere, "admin", UserRole.Admin);
        await policies.SetAssignmentsAsync(soft.Id, [(g.Id, true)], "admin", UserRole.Admin);
        await policies.SetAssignmentsAsync(hard.Id, [(g.Id, true)], "admin", UserRole.Admin);

        var cfg = await effective.ResolveAsync(host.Id);
        Assert.Equal(InboundDefault.DenyEverywhere, cfg.InboundDefault);
        Assert.Contains("Hard", cfg.InboundDefaultSourceRu, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Host_rules_disabled_by_group()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var effective = scope.ServiceProvider.GetRequiredService<EffectiveHostConfigService>();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();

        var host = await AddHostAsync(db, "no-card", OsFamily.Linux);
        await apply.AddRuleAsync(host.Id, new HostRuleDraft
        {
            Order = 0,
            Direction = RuleDirection.In,
            Action = RuleAction.Allow,
            Protocol = RuleProtocol.Tcp,
            Ports = "8080",
            Enabled = true,
        }, "admin", UserRole.Admin);

        await groups.CreateAsync(
            new HostGroupDraft("NoCard-"+Guid.NewGuid().ToString("N")[..6], null, 0, null, null, null, null, false, [host.Id], []),
            "admin", UserRole.Admin);

        var cfg = await effective.ResolveAsync(host.Id);
        Assert.False(cfg.HostRulesEnabled);
        Assert.Empty(cfg.Rules);
    }

    [Fact]
    public async Task Object_expand_and_delete_used_forbidden()
    {
        using var scope = _factory.Services.CreateScope();
        var objects = scope.ServiceProvider.GetRequiredService<NetObjectService>();
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var effective = scope.ServiceProvider.GetRequiredService<EffectiveHostConfigService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();

        var host = await AddHostAsync(db, "obj-host", OsFamily.Linux);
        var addr = await objects.CreateAsync("Office", NetObjectKind.Addresses, "10.1.0.0/16", null, "admin", UserRole.Admin);
        var svc = await objects.CreateAsync("Web", NetObjectKind.Service, "tcp:80,443", null, "admin", UserRole.Admin);

        var g = await groups.CreateAsync(
            new HostGroupDraft("OG-"+Guid.NewGuid().ToString("N")[..6], null, 0, OsFamily.Linux, null, null, null, null, [host.Id], []),
            "admin", UserRole.Admin);
        var p = await policies.CreateAsync("PObj", null, null, "admin", UserRole.Admin);
        await policies.AddRuleAsync(p.Id, new HostRuleDraft
        {
            Order = 0,
            Direction = RuleDirection.In,
            Action = RuleAction.Allow,
            Protocol = RuleProtocol.Tcp,
            ServiceObjectId = svc.Id,
            AddressObjectId = addr.Id,
            Enabled = true,
        }, "admin", UserRole.Admin);
        await policies.SetAssignmentsAsync(p.Id, [(g.Id, true)], "admin", UserRole.Admin);

        var cfg = await effective.ResolveAsync(host.Id);
        Assert.Single(cfg.Rules);
        Assert.Equal("80,443", cfg.Rules[0].Draft.Ports);
        Assert.Contains("10.1.0.0/16", cfg.Rules[0].Draft.RemoteAddresses, StringComparison.Ordinal);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            objects.DeleteAsync(addr.Id, "admin", UserRole.Admin));
        Assert.Contains("используется", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("PObj", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rules_without_order_go_to_the_end_and_edit_keeps_place()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();
        var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();

        // так черновик приходит из формы политики, из сводки и с карты: номер не задан
        static HostRuleDraft Draft(string ports, RuleAction action) => new()
        {
            Direction = RuleDirection.In, Action = action, Protocol = RuleProtocol.Tcp, Ports = ports, Enabled = true,
        };

        var p = await policies.CreateAsync("Order-" + Guid.NewGuid().ToString("N")[..6], null, null, "admin", UserRole.Admin);
        await policies.AddRuleAsync(p.Id, Draft("1001", RuleAction.Allow), "admin", UserRole.Admin);
        await policies.AddRuleAsync(p.Id, Draft("1002", RuleAction.Deny), "admin", UserRole.Admin);
        await policies.AddRuleAsync(p.Id, Draft("1003", RuleAction.Deny), "admin", UserRole.Admin);
        var last = await db.PolicyRules.AsNoTracking().SingleAsync(r => r.PolicyId == p.Id && r.Ports == "1003");
        await policies.UpdateRuleAsync(p.Id, last.Id, Draft("1004", RuleAction.Deny), "admin", UserRole.Admin);
        var inPolicy = await db.PolicyRules.AsNoTracking().Where(r => r.PolicyId == p.Id).OrderBy(r => r.Order).ToListAsync();
        Assert.Equal(["0:1001", "1:1002", "2:1004"], inPolicy.Select(r => $"{r.Order}:{r.Ports}"));

        var host = await AddHostAsync(db, "order-host", OsFamily.Linux);
        await apply.AddRuleAsync(host.Id, Draft("1001", RuleAction.Allow), "admin", UserRole.Admin);
        var second = await apply.AddRuleAsync(host.Id, Draft("1002", RuleAction.Deny), "admin", UserRole.Admin);
        await apply.UpdateRuleAsync(host.Id, second.Id, Draft("1005", RuleAction.Deny), "admin", UserRole.Admin);
        var onHost = await db.HostRules.AsNoTracking().Where(r => r.HostId == host.Id).OrderBy(r => r.Order).ToListAsync();
        Assert.Equal(["0:1001", "1:1005"], onHost.Select(r => $"{r.Order}:{r.Ports}"));
    }

    [Fact]
    public async Task Affected_hosts_diff_and_apply_only_enforce()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();
        var effective = scope.ServiceProvider.GetRequiredService<EffectiveHostConfigService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        await settings.SetAsync(SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5/32", "admin", UserRole.Admin);

        var mon = await AddHostAsync(db, "mon-h", OsFamily.Linux);
        var enf = await AddHostAsync(db, "enf-h", OsFamily.Linux);
        enf.Mode = HostMode.Enforce;
        await db.SaveChangesAsync();

        var g = await groups.CreateAsync(
            new HostGroupDraft("Both-"+Guid.NewGuid().ToString("N")[..6], null, 0, OsFamily.Linux, null, null, null, null, [mon.Id, enf.Id], []),
            "admin", UserRole.Admin);
        var p = await policies.CreateAsync("Batch", null, null, "admin", UserRole.Admin);
        await policies.AddRuleAsync(p.Id, new HostRuleDraft
        {
            Order = 0,
            Direction = RuleDirection.In,
            Action = RuleAction.Allow,
            Protocol = RuleProtocol.Tcp,
            Ports = "443",
            Enabled = true,
        }, "admin", UserRole.Admin);
        await policies.SetAssignmentsAsync(p.Id, [(g.Id, true)], "admin", UserRole.Admin);

        var diffs = await effective.DiffPolicyImpactAsync(p.Id);
        Assert.Equal(2, diffs.Count);
        Assert.Contains(diffs, d => d.HostId == mon.Id && !d.WillApply && d.ChangeRu.Contains("наблюдение", StringComparison.Ordinal));
        Assert.Contains(diffs, d => d.HostId == enf.Id && d.WillApply && d.Added >= 1);

        var rollout = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var id = await rollout.StartAsync(p.Id, [enf.Id], 20, "admin", UserRole.Admin);
        await rollout.TickAsync();
        var detail = await rollout.GetAsync(id);
        Assert.NotNull(detail);
        Assert.Equal(1, detail!.HostTotal);
        enf = await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == enf.Id);
        Assert.Equal(ApplyStatus.Pending, enf.ApplyStatus);
        Assert.True(enf.DesiredVersion >= 1);
        mon = await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == mon.Id);
        Assert.Equal(0, mon.DesiredVersion);
    }

    [Fact]
    public async Task Migration_preserves_host_rules_on_existing_db()
    {
        var path = Path.Combine(Path.GetTempPath(), "mkfw-stage5a-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            // свежая БД через Migrate — таблицы этапа 3+5a
            var opts = new DbContextOptionsBuilder<MkFwDbContext>().UseSqlite($"Data Source={path}").Options;
            await using (var db = new MkFwDbContext(opts))
            {
                await db.Database.MigrateAsync();
                var hostId = Guid.NewGuid();
                db.Hosts.Add(new Host
                {
                    Id = hostId,
                    MachineId = "m-mig",
                    Hostname = "mig-host",
                    OsFamily = OsFamily.Linux,
                    OsName = "Linux",
                    OsVersion = "1",
                    IpAddresses = "[]",
                    AgentVersion = "0.7.0",
                    EnrolledAtUtc = DateTimeOffset.UtcNow,
                });
                db.HostRules.Add(new HostRule
                {
                    Id = Guid.NewGuid(),
                    HostId = hostId,
                    Order = 0,
                    Direction = HostRuleDirection.In,
                    Action = HostRuleAction.Allow,
                    Protocol = HostRuleProtocol.Tcp,
                    Ports = "22",
                    RemoteAddresses = "10.0.0.5/32",
                    Enabled = true,
                    CreatedBy = "admin",
                    CreatedAtUtc = DateTimeOffset.UtcNow,
                });
                await db.SaveChangesAsync();
            }

            await using (var db = new MkFwDbContext(opts))
            {
                Assert.Equal(1, await db.HostRules.CountAsync());
                Assert.True(await db.HostGroups.AnyAsync() == false);
                // новые таблицы существуют
                Assert.Equal(0, await db.Policies.CountAsync());
                Assert.Equal(0, await db.NetObjects.CountAsync());
                var h = await db.Hosts.FirstAsync();
                Assert.False(h.ModeInherited);
                Assert.False(h.InboundDefaultInherited);
            }
        }
        finally
        {
            try { File.Delete(path); } catch { /* */ }
        }
    }

    private static async Task<Host> AddHostAsync(MkFwDbContext db, string name, OsFamily os)
    {
        var h = new Host
        {
            Id = Guid.NewGuid(),
            MachineId = "m-" + name + Guid.NewGuid().ToString("N")[..8],
            Hostname = name,
            OsFamily = os,
            OsName = os.ToString(),
            OsVersion = "1",
            IpAddresses = "[\"10.0.0.8\"]",
            AgentVersion = "0.7.0",
            EnrolledAtUtc = DateTimeOffset.UtcNow,
            Mode = HostMode.MonitorOnly,
            InboundDefault = InboundDefault.AsIs,
        };
        db.Hosts.Add(h);
        await db.SaveChangesAsync();
        return h;
    }
}
