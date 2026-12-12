using System.Net;
using System.Net.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Agent.Apply;
using MkFw.Agent.Monitoring;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Tests;

public class Stage3ApplyTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public Stage3ApplyTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public void Compiler_rejects_outbound_host_rules()
    {
        var result = DesiredStateCompiler.Compile(new CompileInput
        {
            InboundDefault = InboundDefaultKind.AsIs,
            HostRules =
            [
                new HostRuleDraft
                {
                    Order = 0,
                    Direction = RuleDirection.Out,
                    Action = RuleAction.Deny,
                    Protocol = RuleProtocol.Any,
                    Enabled = true,
                },
            ],
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["22"],
            OwnSubnets = [],
        });
        Assert.False(result.Ok);
        Assert.Contains("исходящ", result.ErrorRu!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Compiler_deny_everywhere_emits_ipv4_and_ipv6_drop_and_management()
    {
        var result = DesiredStateCompiler.Compile(new CompileInput
        {
            InboundDefault = InboundDefaultKind.DenyEverywhere,
            HostRules = [],
            ManagementAddresses = [],
            ManagementPorts = ["22", "9090"],
            OwnSubnets = [],
        });
        Assert.True(result.Ok, result.ErrorRu);
        var drops = result.Rules.Where(r => r.Kind == "inbound-default").ToList();
        Assert.Equal(2, drops.Count);
        Assert.Contains(drops, r => r.Family == "ipv4");
        Assert.Contains(drops, r => r.Family == "ipv6");
        var mgmt = result.Rules.Where(r => r.Kind == "management").ToList();
        Assert.True(mgmt.Count >= 4); // 2 порта × 2 семейства
        Assert.Contains(mgmt, r => r.Family == "ipv6");
    }

    [Fact]
    public void Compiler_filters_link_local_own_subnets()
    {
        var filtered = DesiredStateCompiler.FilterOwnSubnets(
            ["10.0.0.0/24", "fe80::1/64", "fe80::abcd%eth0/64", "2001:db8::/64"]);
        Assert.Contains("10.0.0.0/24", filtered);
        Assert.Contains("2001:db8::/64", filtered);
        Assert.DoesNotContain(filtered, s => s.StartsWith("fe80:", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Compiler_own_subnet_and_host_priorities()
    {
        Assert.True(ContainerBridgeNames.IsContainerBridge("docker0"));
        var result = DesiredStateCompiler.Compile(new CompileInput
        {
            InboundDefault = InboundDefaultKind.DenyOwnSubnet,
            HostRules =
            [
                new HostRuleDraft
                {
                    Order = 0,
                    Direction = RuleDirection.In,
                    Action = RuleAction.Allow,
                    Protocol = RuleProtocol.Tcp,
                    Ports = "443",
                    RemoteAddresses = ApplyConstants.OwnSubnetMacro,
                    Enabled = true,
                },
            ],
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["22"],
            OwnSubnets = ["10.0.0.0/24"],
        });
        Assert.True(result.Ok, result.ErrorRu);
        var host = result.Rules.First(r => r.Kind == "host");
        Assert.InRange(host.Priority, ApplyConstants.PriorityHostRuleMin, ApplyConstants.PriorityHostRuleMax);
        Assert.True(host.Priority > ApplyConstants.PriorityManagement);
        Assert.True(host.Priority < ApplyConstants.PriorityInboundDefault);
    }

    [Fact]
    public void Guard_rejects_outbound_set()
    {
        var evil = new CompiledFirewallRule
        {
            Kind = "host",
            Priority = -100,
            Direction = nameof(RuleDirection.Out),
            Action = nameof(RuleAction.Deny),
            Protocol = nameof(RuleProtocol.Any),
            Family = "ipv4",
            UseEgressPolicy = true,
        };
        var server = new ServerAccessGuard.ServerEndpoint([IPAddress.Parse("10.0.0.10")], 8444, false);
        var guard = ServerAccessGuard.EnsureServerAccess([evil], server);
        Assert.False(guard.Ok);
        Assert.Contains("исходящ", guard.ErrorRu!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Guard_deny_everywhere_adds_server_accept()
    {
        var compiled = DesiredStateCompiler.Compile(new CompileInput
        {
            InboundDefault = InboundDefaultKind.DenyEverywhere,
            HostRules = [],
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["22"],
            OwnSubnets = [],
        });
        Assert.True(compiled.Ok, compiled.ErrorRu);
        var server = new ServerAccessGuard.ServerEndpoint([IPAddress.Parse("10.0.0.10")], 8444, false);
        var guard = ServerAccessGuard.EnsureServerAccess(compiled.Rules, server);
        Assert.True(guard.Ok, guard.ErrorRu);
        Assert.Contains(guard.AugmentedRules, r => r.Kind == "server");
    }

    [Fact]
    public async Task Commit_confirmed_applies_nft_after_confirm()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var store = new AppliedRulesStore(dir);
            var applier = new NftApplier(fake, store, new FakeFirewallCmd());
            var desired = SampleDesired(1, "abc");

            var factoryCalls = 0;
            HttpClient CreateConfirm()
            {
                factoryCalls++;
                return new HttpClient(new ConfirmHandler(ok: true))
                {
                    BaseAddress = new Uri("https://10.0.0.5:8444/"),
                };
            }

            var outcome = await applier.ApplyAsync(
                desired, "Enforce", "https://10.0.0.5:8444/", dir, CreateConfirm,
                containerPorts: [], ct: CancellationToken.None);

            Assert.Equal(nameof(ApplyResultStatus.Applied), outcome.Status);
            Assert.Equal(1, factoryCalls);
            Assert.Contains(fake.ApplyScripts, s => s.Contains("table inet mkfw", StringComparison.Ordinal));
            Assert.Null(store.LoadTransaction());
            Assert.Equal(1, store.Load().Version);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task Confirm_failure_rolls_back_nft()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var store = new AppliedRulesStore(dir);
            var applier = new NftApplier(fake, store, new FakeFirewallCmd());
            var desired = SampleDesired(2, "def");

            var outcome = await applier.ApplyAsync(
                desired, "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(ok: false)) { BaseAddress = new Uri("https://10.0.0.5:8444/") },
                containerPorts: [],
                ct: CancellationToken.None);

            Assert.Equal(nameof(ApplyResultStatus.RolledBack), outcome.Status);
            Assert.True(fake.DeleteCalls >= 1 || fake.ApplyScripts.Count >= 2);
            Assert.Null(store.LoadTransaction());
            Assert.Equal(AppliedRulesStore.LoadStatus.Missing, store.TryLoad().Status);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task Recover_unconfirmed_tx_rolls_back()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var store = new AppliedRulesStore(dir);
            var previous = AppliedRulesStore.FromNft(1, "old", "table inet mkfw\ndelete table inet mkfw\ntable inet mkfw { chain input { } }\n");
            store.Save(previous);
            store.SaveTransaction(new AppliedRulesStore.Transaction
            {
                Version = 2,
                Hash = "new",
                Previous = previous,
                Pending = AppliedRulesStore.FromNft(2, "new", "table inet mkfw\ndelete table inet mkfw\ntable inet mkfw { }\n"),
                StartedAtUtc = DateTimeOffset.UtcNow,
                Confirmed = false,
            });

            var applier = new NftApplier(fake, store, new FakeFirewallCmd());
            var outcome = applier.RecoverIncompleteTransaction();
            Assert.NotNull(outcome);
            Assert.Equal(nameof(ApplyResultStatus.RolledBack), outcome!.Status);
            Assert.Contains(fake.ApplyScripts, s => s.Contains("chain input", StringComparison.Ordinal));
            Assert.Null(store.LoadTransaction());
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task Idempotent_same_version_hash_skips_nft()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var store = new AppliedRulesStore(dir);
            var nft = "table inet mkfw\ndelete table inet mkfw\ntable inet mkfw { }\n";
            store.Save(AppliedRulesStore.FromNft(5, "same", nft));
            var applier = new NftApplier(fake, store, new FakeFirewallCmd());
            var outcome = await applier.ApplyAsync(
                SampleDesired(5, "same"), "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(true)) { BaseAddress = new Uri("https://10.0.0.5:8444/") },
                containerPorts: [],
                ct: CancellationToken.None);
            Assert.Equal(nameof(ApplyResultStatus.Applied), outcome.Status);
            Assert.Empty(fake.ApplyScripts);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task MonitorOnly_rejects_apply()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var applier = new NftApplier(fake, new AppliedRulesStore(dir), new FakeFirewallCmd());
            var outcome = await applier.ApplyAsync(
                SampleDesired(1, "h"),
                "MonitorOnly",
                "https://10.0.0.5:8444/",
                dir,
                () => new HttpClient(new ConfirmHandler(true)) { BaseAddress = new Uri("https://10.0.0.5:8444/") },
                containerPorts: [],
                ct: CancellationToken.None);
            Assert.Equal(nameof(ApplyResultStatus.Rejected), outcome.Status);
            Assert.Empty(fake.ApplyScripts);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void Whitelist_forbids_reload_always()
    {
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--reload"]));
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--runtime-to-permanent"]));
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd",
            ["--permanent", "--new-policy=mkfw-forward"]));
        Assert.True(AllowedAgentCommands.IsAllowed("firewall-cmd",
            ["--permanent", "--delete-policy=mkfw-forward"]));
        Assert.True(AllowedAgentCommands.IsAllowed("nft", ["-f", "-"]));
    }

    [Fact]
    public void Dnat_parser_builds_host_to_container_map()
    {
        const string nft = """
            {"nftables":[
              {"rule":{"family":"ip","table":"nat","chain":"DOCKER","expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":9080}},
                {"dnat":{"addr":"172.18.0.3","port":80}}
              ]}},
              {"rule":{"family":"ip","table":"nat","chain":"DOCKER","expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":53}},
                {"dnat":{"addr":"172.18.0.2","port":53}}
              ]}}
            ]}
            """;
        var maps = ContainerDnatParser.Parse(nft);
        Assert.Equal(2, maps.Count);
        Assert.Contains(maps, m => m.HostPort == 9080 && m.ContainerAddress == "172.18.0.3" && m.ContainerPort == 80);
        Assert.Contains(maps, m => m.HostPort == 53 && m.ContainerPort == 53);
        Assert.True(ContainerDnatParser.HasContainerNatChains(nft));
    }

    [Fact]
    public void ClearAll_deletes_mkfw_table()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var store = new AppliedRulesStore(dir);
            store.Save(AppliedRulesStore.FromNft(2, "h", "table inet mkfw\ndelete table inet mkfw\ntable inet mkfw { }\n"));
            var applier = new NftApplier(fake, store, new FakeFirewallCmd());
            var outcome = applier.ClearAll();
            Assert.Equal(nameof(ApplyResultStatus.Cleared), outcome.Status);
            Assert.Equal(1, fake.DeleteCalls);
            Assert.Equal(AppliedRulesStore.LoadStatus.Missing, store.TryLoad().Status);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task SetMode_MonitorOnly_sets_pending_clear_and_accept_cleared()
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
                Hostname = "apply-clear",
                OsFamily = OsFamily.Linux,
                OsName = "Linux",
                OsVersion = "1",
                IpAddresses = "[]",
                AgentVersion = "0.5.0",
                Mode = HostMode.Enforce,
                AppliedVersion = 3,
                DesiredVersion = 3,
                ApplyStatus = ApplyStatus.Applied,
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
                Ports = "65010",
                RemoteAddresses = "",
                Enabled = true,
                CreatedBy = "admin",
                CreatedAtUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
            await apply.SetModeAsync(hostId, HostMode.MonitorOnly, "admin", UserRole.Admin);
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.FindAsync(hostId);
            Assert.Equal(HostMode.MonitorOnly, host!.Mode);
            Assert.Equal(ApplyStatus.PendingClear, host.ApplyStatus);
            Assert.Equal(1, await db.HostRules.CountAsync(r => r.HostId == hostId));
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
            await apply.AcceptApplyResultAsync(hostId, new ApplyResultRequest
            {
                Version = 3,
                Status = nameof(ApplyResultStatus.Cleared),
            });
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.FindAsync(hostId);
            Assert.Equal(HostMode.MonitorOnly, host!.Mode);
            Assert.Equal(ApplyStatus.Cleared, host.ApplyStatus);
            Assert.Equal(0, host.DesiredVersion);
            Assert.Equal(0, host.AppliedVersion);
            Assert.Equal(1, await db.HostRules.CountAsync(r => r.HostId == hostId));
        }
    }

    [Fact]
    public async Task Enforce_MonitorOnly_Enforce_clears_then_reapplies_on_fake()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var store = new AppliedRulesStore(dir);
            store.Save(AppliedRulesStore.FromNft(1, "h1",
                "table inet mkfw\ndelete table inet mkfw\ntable inet mkfw { chain input { tcp dport 65010 accept } }\n"));

            var applier = new NftApplier(fake, store, new FakeFirewallCmd());

            var cleared = applier.ClearAll();
            Assert.Equal(nameof(ApplyResultStatus.Cleared), cleared.Status);
            Assert.Equal(AppliedRulesStore.LoadStatus.Missing, store.TryLoad().Status);

            fake.ApplyScripts.Clear();
            fake.DeleteCalls = 0;
            var outcome = await applier.ApplyAsync(
                SampleDesired(2, "h2"), "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(ok: true)) { BaseAddress = new Uri("https://10.0.0.5:8444/") },
                containerPorts: [],
                ct: CancellationToken.None);
            Assert.Equal(nameof(ApplyResultStatus.Applied), outcome.Status);
            Assert.False(string.IsNullOrWhiteSpace(store.Load().NftRuleset));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void PortList_and_CidrList_validation()
    {
        Assert.True(PortList.TryParse("22,80,8000-8100", out var ports, out _));
        Assert.Equal(3, ports.Count);
        Assert.False(PortList.TryParse("0", out _, out _));
        Assert.True(CidrList.TryParse("10.0.0.0/24,10.0.0.1", out var cidrs, out _));
        Assert.Equal(2, cidrs.Count);
        Assert.True(CidrList.IsIpv6LinkLocal("fe80::1/64"));
        Assert.False(CidrList.IsIpv6LinkLocal("2001:db8::1/64"));
    }

    [Fact]
    public async Task Desired_only_when_pending_frozen_not_live_recompile()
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
                Hostname = "apply-frozen",
                OsFamily = OsFamily.Linux,
                OsName = "Linux",
                OsVersion = "1",
                IpAddresses = "[]",
                AgentVersion = "0.5.0",
                Mode = HostMode.Enforce,
                EnrolledAtUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
            await apply.RequestApplyAsync(hostId, "admin", UserRole.Admin);
            var desired = await apply.GetDesiredAsync(hostId);
            Assert.NotNull(desired);
            Assert.True(desired!.Version >= 1);
            Assert.Equal(2, desired.SchemaVersion);

            await apply.AcceptApplyResultAsync(hostId, new ApplyResultRequest
            {
                Version = desired.Version,
                Status = nameof(ApplyResultStatus.RolledBack),
                Error = "откат: тест",
            });
            Assert.Null(await apply.GetDesiredAsync(hostId));
        }
    }

    [Fact]
    public async Task Apply_result_stale_version_does_not_change_status()
    {
        Guid hostId;
        long version;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            hostId = Guid.NewGuid();
            db.Hosts.Add(new Host
            {
                Id = hostId,
                MachineId = "m-" + hostId.ToString("N")[..12],
                Hostname = "apply-stale",
                OsFamily = OsFamily.Linux,
                OsName = "Linux",
                OsVersion = "1",
                IpAddresses = "[]",
                AgentVersion = "0.5.0",
                Mode = HostMode.Enforce,
                DesiredVersion = 4,
                AppliedVersion = 3,
                ApplyStatus = ApplyStatus.Pending,
                EnrolledAtUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
            version = 4;
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
            await apply.AcceptApplyResultAsync(hostId, new ApplyResultRequest
            {
                Version = version - 1,
                Status = nameof(ApplyResultStatus.Applied),
            });
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.FindAsync(hostId);
            Assert.Equal(ApplyStatus.Pending, host!.ApplyStatus);
            Assert.Equal(3, host.AppliedVersion);
        }
    }

    [Fact]
    public async Task Apply_result_revoked_forbidden()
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
                Hostname = "apply-rev",
                OsFamily = OsFamily.Linux,
                OsName = "Linux",
                OsVersion = "1",
                IpAddresses = "[]",
                AgentVersion = "0.5.0",
                Mode = HostMode.Enforce,
                IsRevoked = true,
                EnrolledAtUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
            var ex = await Assert.ThrowsAsync<MkFw.Server.Agents.AgentProtocolException>(() =>
                apply.AcceptApplyResultAsync(hostId, new ApplyResultRequest
                {
                    Version = 1,
                    Status = nameof(ApplyResultStatus.Applied),
                }));
            Assert.Equal(403, ex.StatusCode);
        }
    }

    [Fact]
    public async Task ReadOnly_cannot_change_rules_or_mode()
    {
        await AuthTestHelper.EnsureReadOnlyUserAsync(_factory);
        Guid hostId;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            hostId = Guid.NewGuid();
            db.Hosts.Add(new Host
            {
                Id = hostId,
                MachineId = "m-" + hostId.ToString("N")[..12],
                Hostname = "apply-ro",
                OsFamily = OsFamily.Linux,
                OsName = "Linux",
                OsVersion = "1",
                IpAddresses = "[]",
                AgentVersion = "0.5.0",
                Mode = HostMode.MonitorOnly,
                EnrolledAtUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
            await Assert.ThrowsAsync<PanelAccessException>(() =>
                apply.SetModeAsync(hostId, HostMode.Enforce, "reader", UserRole.ReadOnly));
            await Assert.ThrowsAsync<PanelAccessException>(() =>
                apply.AddRuleAsync(hostId, new HostRuleDraft
                {
                    Order = 0,
                    Direction = RuleDirection.In,
                    Action = RuleAction.Allow,
                    Protocol = RuleProtocol.Tcp,
                    Ports = "80",
                    Enabled = true,
                }, "reader", UserRole.ReadOnly));
        }
    }

    [Fact]
    public async Task Apply_settings_and_request_write_audit_and_desired_row()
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
                Hostname = "apply-audit",
                OsFamily = OsFamily.Linux,
                OsName = "Linux",
                OsVersion = "1",
                IpAddresses = "[]",
                AgentVersion = "0.5.0",
                Mode = HostMode.MonitorOnly,
                EnrolledAtUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
            await apply.SetModeAsync(hostId, HostMode.Enforce, "admin", UserRole.Admin);
            await apply.AddRuleAsync(hostId, new HostRuleDraft
            {
                Order = 0,
                Direction = RuleDirection.In,
                Action = RuleAction.Allow,
                Protocol = RuleProtocol.Tcp,
                Ports = "443",
                Enabled = true,
            }, "admin", UserRole.Admin);
            await apply.RequestApplyAsync(hostId, "admin", UserRole.Admin);
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.FindAsync(hostId);
            Assert.NotNull(host);
            Assert.Equal(ApplyStatus.Pending, host!.ApplyStatus);
            Assert.True(host.DesiredVersion >= 1);
            var frozen = await db.HostDesiredStates.FindAsync(hostId);
            Assert.NotNull(frozen);
            Assert.Equal(host.DesiredVersion, frozen!.Version);
            Assert.False(string.IsNullOrWhiteSpace(frozen.RulesJson));
            Assert.Contains("\"family\"", frozen.RulesJson, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static DesiredStateDto SampleDesired(long version, string hash) =>
        new()
        {
            SchemaVersion = 2,
            Version = version,
            Hash = hash,
            ConfirmWindowSeconds = 30,
            Rules =
            [
                new CompiledFirewallRule
                {
                    Kind = "host",
                    Priority = -1000,
                    Direction = "In",
                    Action = "Allow",
                    Protocol = "Tcp",
                    Port = "80",
                    Family = "ipv4",
                },
            ],
        };

    private static string TempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-apply-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDelete(string dir)
    {
        try { Directory.Delete(dir, true); } catch { /* */ }
    }

    private sealed class FakeNftCmd : INftCmd
    {
        public bool Available { get; set; } = true;
        public List<string> ApplyScripts { get; } = [];
        public int DeleteCalls { get; set; }

        public bool IsAvailable() => Available;

        public (int ExitCode, string Stdout, string Stderr) ApplyFile(string nftScript, TimeSpan timeout)
        {
            ApplyScripts.Add(nftScript);
            return (0, "", "");
        }

        public string ListMkFwTableJson(TimeSpan timeout) => "";

        public (int ExitCode, string Stdout, string Stderr) DeleteMkFwTable(TimeSpan timeout)
        {
            DeleteCalls++;
            return (0, "", "");
        }

        public string ListRulesetJson(TimeSpan timeout) => "{\"nftables\":[]}";
    }

    private sealed class FakeFirewallCmd : IFirewallCmd
    {
        public (int ExitCode, string Stdout, string Stderr) Run(IReadOnlyList<string> args, TimeSpan timeout)
        {
            if (args is ["--state"]) return (1, "not running\n", "");
            return (0, "", "");
        }
    }

    private sealed class ConfirmHandler(bool ok) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri?.AbsolutePath.Contains("confirm", StringComparison.OrdinalIgnoreCase) == true)
            {
                return Task.FromResult(new HttpResponseMessage(
                    ok ? HttpStatusCode.OK : HttpStatusCode.RequestTimeout));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
