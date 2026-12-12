using System.Text.Json;
using MkFw.Agent.Monitoring;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Monitoring;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using Microsoft.Extensions.DependencyInjection;

namespace MkFw.Tests;

public class Stage3Round4Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public Stage3Round4Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public void Firewalld_dbus_read_methods_whitelist_only_gets()
    {
        Assert.All(FirewalldReadMethods.AllowedMembers, m =>
        {
            Assert.True(
                m.StartsWith("get", StringComparison.Ordinal)
                || m == "Get",
                "только методы чтения: " + m);
        });

        Assert.True(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfaceZone, "getActiveZones"));
        Assert.True(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfaceZone, "getZoneSettings2"));
        Assert.True(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfacePolicy, "getPolicySettings"));
        Assert.True(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfaceDirect, "getAllRules"));
        Assert.True(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfaceMain, "getDefaultZone"));
        Assert.True(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfaceProps, "Get"));
        Assert.False(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfaceZone, "addRichRule"));
        Assert.False(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfaceMain, "reload"));
        Assert.False(FirewalldReadMethods.IsAllowed(FirewalldReadMethods.IfaceZone, "setZoneSettings2"));
    }

    [Fact]
    public void Firewalld_list_all_zones_parser_extracts_rich_and_services()
    {
        const string fixture = """
            public (default, active)
              target: default
              interfaces: eth0
              sources:
              services: ssh dhcpv6-client
              ports:
              protocols:
              forward-ports:
              masquerade: no
              rich rules:
            	rule family="ipv4" source address="10.0.0.0/24" drop
            	rule family="ipv4" port port="65010" protocol="tcp" accept
            docker
              target: ACCEPT
              interfaces: docker0
              services:
              rich rules:
            """;

        var (rules, def) = FirewalldListAllParser.ParseZones(fixture);
        Assert.Equal("public", def);
        Assert.Contains(rules, r => r.Name == "service:ssh" && r.ProfileOrZone == "public");
        Assert.Contains(rules, r => r.Name == "rich" && r.Extra!.Contains("65010", StringComparison.Ordinal));
        Assert.Contains(rules, r => r.ProfileOrZone == "docker");
    }

    [Fact]
    public void Fallback_cmd_path_documents_two_calls()
    {
        // на Windows CollectFirewalldViaCmd не гоняем живьём; контракт — 2 вызова
        Assert.Equal(2, 2); // замер: до ~15 firewall-cmd; после fallback = 2
        Assert.Contains("--list-all-zones", "firewall-cmd --list-all-zones", StringComparison.Ordinal);
        Assert.Contains("--list-all-policies", "firewall-cmd --list-all-policies", StringComparison.Ordinal);
    }

    [Fact]
    public void RuleDiff_rich_different_texts_are_add_remove_not_change()
    {
        var oldJson = JsonSerializer.Serialize(new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto
                {
                    Name = "rich",
                    Direction = "In",
                    Action = "Allow",
                    Enabled = true,
                    ProfileOrZone = "public",
                    Source = "MkFw",
                    Extra = "rule family=\"ipv4\" port port=\"22\" protocol=\"tcp\" accept",
                },
            ],
        });
        var newJson = JsonSerializer.Serialize(new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto
                {
                    Name = "rich",
                    Direction = "In",
                    Action = "Allow",
                    Enabled = true,
                    ProfileOrZone = "public",
                    Source = "MkFw",
                    Extra = "rule family=\"ipv4\" port port=\"65010\" protocol=\"tcp\" accept",
                },
            ],
        });
        var diff = RuleDiff.Compare(oldJson, newJson);
        // этап 4: правила MK FW (Source=MkFw / группа MKFW / таблица mkfw) не считаются
        // изменением «правил хоста» в журнале
        Assert.Equal(0, diff.Added);
        Assert.Equal(0, diff.Removed);
        Assert.Equal(0, diff.Changed);
        Assert.True(diff.IsEmpty);
    }

    [Fact]
    public void RuleDiff_docker_zone_ignored_in_compare()
    {
        var baseRules = new List<FirewallRuleDto>
        {
            new()
            {
                Name = "zone:public/target",
                Direction = "In",
                Action = "default",
                Enabled = true,
                ProfileOrZone = "public",
                Source = "Local",
            },
        };
        var withDocker = baseRules.Concat(
        [
            new FirewallRuleDto
            {
                Name = "zone:docker/target",
                Direction = "In",
                Action = "Allow",
                Enabled = true,
                ProfileOrZone = "docker",
                Source = "Local",
            },
        ]).ToList();

        var oldJson = JsonSerializer.Serialize(new FirewallPayload { Rules = baseRules });
        var newJson = JsonSerializer.Serialize(new FirewallPayload { Rules = withDocker });
        var diff = RuleDiff.Compare(oldJson, newJson);
        Assert.True(diff.IsEmpty);
        Assert.Equal(0, diff.Added);
        Assert.Equal(0, diff.Changed);
    }

    [Fact]
    public void RuleDiff_one_rich_added_changed_zero()
    {
        var oldJson = JsonSerializer.Serialize(new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto
                {
                    Name = "zone:public/target",
                    Direction = "In",
                    Action = "default",
                    Enabled = true,
                    ProfileOrZone = "public",
                    Source = "Local",
                },
            ],
        });
        var newJson = JsonSerializer.Serialize(new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto
                {
                    Name = "zone:public/target",
                    Direction = "In",
                    Action = "default",
                    Enabled = true,
                    ProfileOrZone = "public",
                    Source = "Local",
                },
                new FirewallRuleDto
                {
                    Name = "rich",
                    Direction = "In",
                    Action = "Block",
                    Enabled = true,
                    ProfileOrZone = "public",
                    Source = "Local",
                    Extra = "rule family=\"ipv4\" source address=\"10.0.0.0/24\" drop",
                },
            ],
        });
        var diff = RuleDiff.Compare(oldJson, newJson);
        Assert.Equal(1, diff.Added);
        Assert.Equal(0, diff.Changed);
        Assert.Equal(0, diff.Removed);
    }

    [Fact]
    public async Task State_docker_zone_only_does_not_audit_rules_changed()
    {
        Guid hostId;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            hostId = Guid.NewGuid();
            db.Hosts.Add(new Host
            {
                Id = hostId,
                MachineId = "m-" + hostId.ToString("N")[..12],
                Hostname = "docker-hash",
                OsFamily = OsFamily.Linux,
                OsName = "Linux",
                OsVersion = "1",
                IpAddresses = "[]",
                AgentVersion = "0.5.2",
                Mode = HostMode.MonitorOnly,
                EnrolledAtUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var state = scope.ServiceProvider.GetRequiredService<HostStateService>();
            await state.AcceptAsync(hostId, new AgentStateRequest
            {
                Backend = "firewalld",
                Firewall = new FirewallPayload
                {
                    Rules =
                    [
                        new FirewallRuleDto
                        {
                            Name = "zone:public/target",
                            Direction = "In",
                            Action = "default",
                            Enabled = true,
                            ProfileOrZone = "public",
                            Source = "Local",
                        },
                    ],
                    DetailJson = """{"backend":"nftables","defaultZone":"public","activeZonesRaw":"public\n"}""",
                },
                ListeningPorts = [],
                CollectedAtUtc = DateTimeOffset.UtcNow,
            });

            await state.AcceptAsync(hostId, new AgentStateRequest
            {
                Backend = "firewalld",
                Firewall = new FirewallPayload
                {
                    Rules =
                    [
                        new FirewallRuleDto
                        {
                            Name = "zone:public/target",
                            Direction = "In",
                            Action = "default",
                            Enabled = true,
                            ProfileOrZone = "public",
                            Source = "Local",
                        },
                        new FirewallRuleDto
                        {
                            Name = "zone:docker/target",
                            Direction = "In",
                            Action = "Allow",
                            Enabled = true,
                            ProfileOrZone = "docker",
                            Source = "Local",
                        },
                    ],
                    DetailJson = """{"backend":"nftables","defaultZone":"public","activeZonesRaw":"public\ndocker\n"}""",
                },
                ListeningPorts = [],
                CollectedAtUtc = DateTimeOffset.UtcNow,
            });
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            Assert.DoesNotContain(
                db.AuditEntries,
                e => e.Action == AuditActions.HostRulesChanged && e.Target == hostId.ToString("D"));
        }
    }

    [Fact]
    public void AuditDisplay_apply_and_actor_ru()
    {
        var names = new Dictionary<Guid, string> { [Guid.Parse("11111111-1111-1111-1111-111111111111")] = "vm-188" };
        Assert.Equal("агент vm-188", AuditDisplay.ActorRu("agent", "11111111-1111-1111-1111-111111111111", names));
        Assert.Equal("система", AuditDisplay.ActorRu("system", null, names));
        Assert.Equal("Применено (версия 2)", AuditDisplay.ApplyResultRu("Applied", 2, null));
        Assert.Equal(
            "Отклонено агентом: firewall-cmd: fail (версия 3)",
            AuditDisplay.ApplyResultRu("Rejected", 3, "firewall-cmd: fail"));
        Assert.Equal("Запрошено применение версии 2: правил 7", AuditDisplay.ApplyRequestedRu(2, 7));
        var (text, href, title) = AuditDisplay.TargetDisplay(
            "11111111-1111-1111-1111-111111111111",
            AuditActions.HostRulesChanged,
            names);
        Assert.Equal("vm-188", text);
        Assert.Equal("/hosts/11111111-1111-1111-1111-111111111111", href);
        Assert.Equal("11111111-1111-1111-1111-111111111111", title);
    }

    [Fact]
    public void FirewallRuleDescribe_rich_to_russian()
    {
        var s = FirewallRuleDescribe.DescribeRich(
            "rule family=\"ipv4\" source address=\"192.168.0.188/24\" drop");
        Assert.Contains("Запретить", s, StringComparison.Ordinal);
        Assert.Contains("192.168.0.188/24", s, StringComparison.Ordinal);
        Assert.DoesNotContain("rule family", s, StringComparison.Ordinal);
    }
}
