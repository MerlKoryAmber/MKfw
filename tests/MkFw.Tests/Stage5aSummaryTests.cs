using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Ui;
using MkFw.Server.Users;

namespace MkFw.Tests;

[Collection("Stage5a")]
public class Stage5aSummaryTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public Stage5aSummaryTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public void Subnet_collapse_ipv4_24_and_single_ip()
    {
        var one = SubnetCollapse.Collapse(["10.1.2.3"]);
        Assert.Single(one);
        Assert.Equal("10.1.2.3", one[0].Display);

        var many = SubnetCollapse.Collapse(["10.1.2.3", "10.1.2.9", "10.1.2.15"]);
        Assert.Single(many);
        Assert.Equal("10.1.2.0/24", many[0].Display);
        Assert.Equal(3, many[0].UniqueIpCount);

        var twoBuckets = SubnetCollapse.Collapse(["10.1.2.3", "10.1.3.4"]);
        Assert.Equal(2, twoBuckets.Count);
    }

    [Fact]
    public void Coverage_allow_vs_inbound_default()
    {
        var compiled = CompileResult.Success(
            [
                new CompiledFirewallRule
                {
                    Kind = "host",
                    Priority = -1000,
                    Direction = "In",
                    Action = "Allow",
                    Protocol = "Tcp",
                    Port = "443",
                    RemoteAddress = "10.0.0.0/8",
                    Family = "ipv4",
                },
            ],
            "h");

        Assert.Equal(
            CoverageMark.Covered,
            ConnectionCoverage.EvaluateInbound(
                "tcp", 443, "10.1.2.3", compiled, InboundDefault.DenyOwnSubnet, ["10.1.2.0/24"]));

        Assert.Equal(
            CoverageMark.WillClose,
            ConnectionCoverage.EvaluateInbound(
                "tcp", 80, "10.1.2.3", compiled, InboundDefault.DenyOwnSubnet, ["10.1.2.0/24"]));

        Assert.Equal(
            CoverageMark.None,
            ConnectionCoverage.EvaluateInbound(
                "tcp", 80, "8.8.8.8", compiled, InboundDefault.DenyOwnSubnet, ["10.1.2.0/24"]));

        Assert.Equal(
            CoverageMark.WillClose,
            ConnectionCoverage.EvaluateInbound(
                "tcp", 80, "8.8.8.8", compiled, InboundDefault.DenyEverywhere, []));
    }

    [Fact]
    public void RuPlural_rules_and_hosts()
    {
        Assert.Equal("1 правило", RuPlural.Rules(1));
        Assert.Equal("2 правила", RuPlural.Rules(2));
        Assert.Equal("5 правил", RuPlural.Rules(5));
        Assert.Equal("11 правил", RuPlural.Rules(11));
        Assert.Equal("21 правило", RuPlural.Rules(21));
        Assert.Equal("1 хост", RuPlural.Hosts(1));
        Assert.Equal("3 хоста", RuPlural.Hosts(3));
        Assert.Equal("10 хостов", RuPlural.Hosts(10));
        Assert.Equal("+1 правило", RuPlural.PlusRules(1));
        Assert.Equal("Применить на 1 хост", RuPlural.ApplyOnHosts(1));
    }

    [Fact]
    public async Task Drafts_from_selection_host_and_policy()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
        var policies = scope.ServiceProvider.GetRequiredService<PolicyService>();
        var summary = scope.ServiceProvider.GetRequiredService<ConnectionSummaryService>();

        var host = new Host
        {
            Id = Guid.NewGuid(),
            Hostname = "sum-" + Guid.NewGuid().ToString("N")[..6],
            MachineId = Guid.NewGuid().ToString("N"),
            OsFamily = OsFamily.Linux,
            OsName = "Linux",
            OsVersion = "1",
            IpAddresses = "[\"10.0.0.8\"]",
            AgentVersion = "0.7.1",
            Mode = HostMode.MonitorOnly,
            ModeInherited = false,
            InboundDefault = InboundDefault.DenyOwnSubnet,
            InboundDefaultInherited = false,
            EnrolledAtUtc = DateTimeOffset.UtcNow,
        };
        db.Hosts.Add(host);
        db.NetConnections.Add(new NetConnection
        {
            HostId = host.Id,
            Direction = "Inbound",
            Protocol = "TCP",
            LocalPort = 8080,
            RemoteAddress = "10.9.8.7",
            RemotePort = 0,
            Process = "/usr/bin/app",
            ConnCount = 4,
            FirstSeenUtc = DateTimeOffset.UtcNow.AddHours(-1),
            LastSeenUtc = DateTimeOffset.UtcNow,
        });
        db.NetConnections.Add(new NetConnection
        {
            HostId = host.Id,
            Direction = "Outbound",
            Protocol = "TCP",
            LocalPort = 0,
            RemoteAddress = "1.2.3.4",
            RemotePort = 443,
            Process = "curl",
            ConnCount = 2,
            FirstSeenUtc = DateTimeOffset.UtcNow.AddHours(-1),
            LastSeenUtc = DateTimeOffset.UtcNow,
        });
        await db.SaveChangesAsync();

        // адреса управления — иначе Preview/Compile может упасть
        var settings = scope.ServiceProvider.GetRequiredService<MkFw.Server.Settings.ISettingsService>();
        await settings.SetAsync(
            MkFw.Server.Settings.SettingRegistry.ApplyManagementAddressesKey,
            "10.0.0.5",
            "admin",
            UserRole.Admin);

        var data = await summary.ForHostAsync(host.Id, SummaryPeriod.Hours24);
        Assert.NotEmpty(data.Inbound);
        var inRow = Assert.Single(data.Inbound);
        Assert.Equal(8080, inRow.LocalPort);
        Assert.Contains("10.9.8.7", inRow.SourcesDisplay, StringComparison.Ordinal);

        var draft = ConnectionSummaryService.DraftFromInbound(inRow);
        Assert.Equal(RuleDirection.In, draft.Direction);
        Assert.Equal(RuleAction.Allow, draft.Action);
        Assert.Equal("8080", draft.Ports);

        await apply.AddRuleAsync(host.Id, draft, "admin", UserRole.Admin);
        var hostRules = await apply.ListRulesAsync(host.Id);
        Assert.Contains(hostRules, r => r.Ports == "8080");

        var policy = await policies.CreateAsync(
            "pol-sum-" + Guid.NewGuid().ToString("N")[..6], null, null, "admin", UserRole.Admin);
        var d2 = ConnectionSummaryService.DraftFromInbound(inRow);
        d2 = new HostRuleDraft
        {
            Direction = d2.Direction,
            Action = d2.Action,
            Protocol = d2.Protocol,
            Ports = "9090",
            RemoteAddresses = d2.RemoteAddresses,
            Comment = d2.Comment,
            Enabled = true,
        };
        await policies.AddRuleAsync(policy.Id, d2, "admin", UserRole.Admin);
        var detail = await policies.GetAsync(policy.Id);
        Assert.NotNull(detail);
        Assert.Contains(detail!.Rules, r => r.Ports == "9090");

        Assert.NotEmpty(data.Outbound);
        var outDraft = ConnectionSummaryService.DraftFromOutbound(data.Outbound[0]);
        Assert.Equal(RuleDirection.Out, outDraft.Direction);
    }
}
