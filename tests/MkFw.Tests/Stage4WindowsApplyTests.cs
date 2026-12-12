using System.Net;
using System.Net.Http;
using System.Text.Json;
using MkFw.Agent.Apply;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Monitoring;

namespace MkFw.Tests;

public class Stage4WindowsApplyTests
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    [Fact]
    public void Builder_deny_subnet_plus_allows_emits_tcp_complement_udp_all_icmp()
    {
        var compiled = DesiredStateCompiler.Compile(new CompileInput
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
                    Ports = "22",
                    RemoteAddresses = "10.0.0.0/24",
                    Enabled = true,
                },
                new HostRuleDraft
                {
                    Order = 1,
                    Direction = RuleDirection.In,
                    Action = RuleAction.Allow,
                    Protocol = RuleProtocol.Tcp,
                    Ports = "3389",
                    RemoteAddresses = "10.0.0.0/24",
                    Enabled = true,
                },
                new HostRuleDraft
                {
                    Order = 2,
                    Direction = RuleDirection.In,
                    Action = RuleAction.Allow,
                    Protocol = RuleProtocol.Tcp,
                    Ports = "65010",
                    RemoteAddresses = "10.0.0.0/24",
                    Enabled = true,
                },
            ],
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["22", "3389", "5985", "5986"],
            OwnSubnets = ["10.0.0.0/24"],
        });
        Assert.True(compiled.Ok, compiled.ErrorRu);

        var server = new ServerAccessGuard.ServerEndpoint([IPAddress.Parse("10.0.0.10")], 8444, false);
        var guard = ServerAccessGuard.EnsureServerAccess(compiled.Rules, server);
        Assert.True(guard.Ok, guard.ErrorRu);

        var rules = WindowsRuleSetBuilder.Build(guard.AugmentedRules, new WindowsBuildContext
        {
            ServerAddresses = ["10.0.0.10"],
        });

        var tcp = rules.Where(r => r.Protocol == "TCP" && r.Action == "Block").ToList();
        Assert.NotEmpty(tcp);
        Assert.Contains(tcp, r => r.LocalPorts == "1-21,23-3388,3390-65009,65011-65535"
                                  || (r.LocalPorts?.Contains("1-21", StringComparison.Ordinal) == true
                                      && r.LocalPorts.Contains("65011-65535", StringComparison.Ordinal)));

        // точная строка по ТЗ (management ports тоже вырезаны: 5985/5986)
        var expectedTcp = PortSet.All();
        expectedTcp.ExceptWith(PortSet.FromTokens(["22", "3389", "65010", "5985", "5986"]));
        Assert.Contains(tcp, r => r.LocalPorts == expectedTcp.ToRangesString());

        var udp = rules.Where(r => r.Protocol == "UDP" && r.Action == "Block").ToList();
        Assert.NotEmpty(udp);
        // порты управления — только TCP; UDP без UDP-разрешений = 1-65535
        Assert.Contains(udp, r => r.LocalPorts == "1-65535");

        Assert.Contains(rules, r => r.Protocol == "ICMPv4" && r.Action == "Block");

        // сервер вырезан из адресов запрета
        foreach (var r in rules.Where(x => x.Action == "Block"))
        {
            Assert.DoesNotContain("10.0.0.10", r.RemoteAddresses ?? "", StringComparison.Ordinal);
            Assert.False(string.Equals(r.RemoteAddresses, "10.0.0.0/24", StringComparison.Ordinal),
                "должен быть диапазон без сервера, не целый /24");
        }
    }

    [Fact]
    public void Builder_partial_allow_splits_deny_by_address()
    {
        var deny = new CompiledFirewallRule
        {
            Kind = "inbound-default",
            Priority = -50,
            Direction = "In",
            Action = "Deny",
            Protocol = "Any",
            RemoteAddress = "10.0.0.0/24",
            Family = "ipv4",
        };
        var allow = new CompiledFirewallRule
        {
            Kind = "host",
            Priority = -1000,
            Direction = "In",
            Action = "Allow",
            Protocol = "Tcp",
            Port = "443",
            RemoteAddress = "10.0.0.50/32",
            Family = "ipv4",
        };

        var rules = WindowsRuleSetBuilder.Build([deny, allow]);
        var blocks = rules.Where(r => r.Action == "Block" && r.Protocol == "TCP").ToList();
        Assert.True(blocks.Count >= 2, "ожидался split: регион allow и остаток");
        Assert.Contains(blocks, b => b.LocalPorts?.Contains("443", StringComparison.Ordinal) != true
                                     || b.RemoteAddresses?.Contains("10.0.0.50", StringComparison.Ordinal) == true);
    }

    [Fact]
    public void Builder_splits_when_over_1000_addresses()
    {
        // разреженные /32 (шаг 2) — не сливаются в один диапазон
        var addrs = IpRangeSet.Empty(System.Net.Sockets.AddressFamily.InterNetwork);
        for (var i = 0; i < 1005; i++)
        {
            var host = i * 2;
            var a = (host / 256) % 256;
            var b = host % 256;
            Assert.True(IpRangeSet.TryFromCidr($"10.2.{a}.{b}/32", out var one, out _));
            addrs.UnionWith(one);
        }

        var chunks = addrs.ToWindowsAddressChunks(1000);
        Assert.True(chunks.Count >= 2, $"ожидалось ≥2 чанка, получено {chunks.Count}, ranges={addrs.RangeCount}");
        Assert.All(chunks, c => Assert.True(c.Split(',').Length <= 1000));
    }

    [Fact]
    public void Guard_carves_server_from_deny_set()
    {
        var compiled = DesiredStateCompiler.Compile(new CompileInput
        {
            InboundDefault = InboundDefaultKind.DenyEverywhere,
            HostRules = [],
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["22", "3389"],
            OwnSubnets = [],
        });
        Assert.True(compiled.Ok, compiled.ErrorRu);
        var server = new ServerAccessGuard.ServerEndpoint([IPAddress.Parse("10.0.0.10")], 8444, false);
        var guard = ServerAccessGuard.EnsureServerAccess(compiled.Rules, server);
        Assert.True(guard.Ok, guard.ErrorRu);
        Assert.Contains(guard.AugmentedRules, r => r.Kind == "server");

        var win = WindowsRuleSetBuilder.Build(guard.AugmentedRules, new WindowsBuildContext
        {
            ServerAddresses = ["10.0.0.10"],
        });
        Assert.DoesNotContain(win, r => (r.RemoteAddresses ?? "").Contains("10.0.0.10", StringComparison.Ordinal));
    }

    [Fact]
    public void Guard_disabled_path_would_include_server_in_raw_deny()
    {
        // без Guard/builder carve сервер остаётся в «сыром» deny everywhere
        var compiled = DesiredStateCompiler.Compile(new CompileInput
        {
            InboundDefault = InboundDefaultKind.DenyEverywhere,
            HostRules = [],
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["22"],
            OwnSubnets = [],
        });
        Assert.True(compiled.Ok, compiled.ErrorRu);
        var raw = WindowsRuleSetBuilder.Build(compiled.Rules); // без server carve
        Assert.Contains(raw, r => r.Action == "Block" && (r.RemoteAddresses == "*" || r.RemoteAddresses is null));
    }

    /// <summary>Ревью Claude 13.12: первое применение без подтверждения — файрвол снова выключен.</summary>
    [Fact]
    public async Task First_apply_rollback_restores_disabled_profiles()
    {
        var dir = TempDir();
        try
        {
            var fw = new FakeWindowsFirewall();
            var applier = new WindowsFirewallApplier(fw, new AppliedRulesStore(dir));
            var outcome = await applier.ApplyAsync(
                SampleDesired(1, "abc"), "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(false)) { BaseAddress = new Uri("https://10.0.0.5:8444/") });

            Assert.Equal(nameof(ApplyResultStatus.RolledBack), outcome.Status);
            Assert.Empty(fw.MkFwRules);
            Assert.All(fw.Profiles, p => Assert.False(p.Enabled));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    /// <summary>Включённый профиль с исходящими «Запретить» MK FW не трогает.</summary>
    [Fact]
    public async Task Enabled_profile_defaults_are_not_changed()
    {
        var dir = TempDir();
        try
        {
            var fw = new FakeWindowsFirewall();
            foreach (var p in fw.Profiles) { p.Enabled = true; p.DefaultInbound = "Allow"; p.DefaultOutbound = "Block"; }
            var applier = new WindowsFirewallApplier(fw, new AppliedRulesStore(dir));
            var outcome = await applier.ApplyAsync(
                SampleDesired(1, "abc"), "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(true)) { BaseAddress = new Uri("https://10.0.0.5:8444/") });

            Assert.Equal(nameof(ApplyResultStatus.Applied), outcome.Status);
            Assert.All(fw.Profiles, p => Assert.Equal("Block", p.DefaultOutbound));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task Applier_commit_confirmed_and_rollback()
    {
        var dir = TempDir();
        try
        {
            var fw = new FakeWindowsFirewall();
            var store = new AppliedRulesStore(dir);
            var applier = new WindowsFirewallApplier(fw, store);

            var desired = SampleDesired(1, "abc");
            var outcome = await applier.ApplyAsync(
                desired, "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(true)) { BaseAddress = new Uri("https://10.0.0.5:8444/") });
            Assert.Equal(nameof(ApplyResultStatus.Applied), outcome.Status);
            Assert.NotEmpty(fw.MkFwRules);
            Assert.True(fw.TransparentEnableCalls >= 1);

            fw.ForeignRules.Add(new WindowsFirewallRuleSpec
            {
                Name = "foreign",
                Description = "чужое",
                Action = "Allow",
                Protocol = "TCP",
                Grouping = "Other",
            });

            var outcome2 = await applier.ApplyAsync(
                SampleDesired(2, "def"), "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(false)) { BaseAddress = new Uri("https://10.0.0.5:8444/") });
            Assert.Equal(nameof(ApplyResultStatus.RolledBack), outcome2.Status);
            Assert.Contains(fw.ForeignRules, r => r.Name == "foreign");
            Assert.DoesNotContain(fw.ForeignRules, r => r.Grouping == "MKFW");
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void Applier_recover_unconfirmed_tx_rolls_back_profiles()
    {
        var dir = TempDir();
        try
        {
            var fw = new FakeWindowsFirewall();
            var store = new AppliedRulesStore(dir);
            var previousProfiles = new List<WindowsProfileState>
            {
                new()
                {
                    Name = "Domain",
                    ProfileBit = 1,
                    Enabled = false,
                    DefaultInbound = "Allow",
                    DefaultOutbound = "Allow",
                },
            };
            var previous = AppliedRulesStore.FromWindows(1, "old", "[]", previousProfiles);
            store.Save(previous);
            store.SaveTransaction(new AppliedRulesStore.Transaction
            {
                Version = 2,
                Hash = "new",
                Previous = previous,
                Pending = AppliedRulesStore.FromWindows(2, "new", "[]", previousProfiles),
                StartedAtUtc = DateTimeOffset.UtcNow,
                Confirmed = false,
            });

            var applier = new WindowsFirewallApplier(fw, store);
            var outcome = applier.RecoverIncompleteTransaction();
            Assert.NotNull(outcome);
            Assert.Equal(nameof(ApplyResultStatus.RolledBack), outcome!.Status);
            Assert.True(fw.SetProfilesCalls >= 1 || fw.RemoveCalls >= 1);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void Applier_monitor_only_clear_restores_profiles()
    {
        var dir = TempDir();
        try
        {
            var fw = new FakeWindowsFirewall();
            var store = new AppliedRulesStore(dir);
            var profiles = new List<WindowsProfileState>
            {
                new()
                {
                    Name = "Private",
                    ProfileBit = 2,
                    Enabled = false,
                    DefaultInbound = "Allow",
                    DefaultOutbound = "Allow",
                },
            };
            store.Save(AppliedRulesStore.FromWindows(3, "h", "[]", profiles));
            fw.MkFwRules.Add(new WindowsFirewallRuleSpec
            {
                Name = "MKFW test 1",
                Description = "t",
                Action = "Block",
                Protocol = "TCP",
                LocalPorts = "1-65535",
            });

            var applier = new WindowsFirewallApplier(fw, store);
            var outcome = applier.ClearAll();
            Assert.Equal(nameof(ApplyResultStatus.Cleared), outcome.Status);
            Assert.Empty(fw.MkFwRules);
            Assert.True(fw.SetProfilesCalls >= 1);
            Assert.Equal(AppliedRulesStore.LoadStatus.Missing, store.TryLoad().Status);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task Applier_gpo_rejects()
    {
        var dir = TempDir();
        try
        {
            var fw = new FakeWindowsFirewall
            {
                LocalRulesBlockedByGpo = true,
                GpoBlockReasonRu = "Локальные правила файрвола запрещены групповой политикой домена",
            };
            var applier = new WindowsFirewallApplier(fw, new AppliedRulesStore(dir));
            var outcome = await applier.ApplyAsync(
                SampleDesired(1, "h"), "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(true)) { BaseAddress = new Uri("https://10.0.0.5:8444/") });
            Assert.Equal(nameof(ApplyResultStatus.Rejected), outcome.Status);
            Assert.Contains("групповой политикой", outcome.ErrorRu!, StringComparison.OrdinalIgnoreCase);
            Assert.Empty(fw.MkFwRules);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void RuleDiff_ignores_mkfw_and_describes_nft_ports_ru()
    {
        const string prev =
            "{\"rules\":[{\"name\":\"filter/INPUT\",\"action\":\"Allow\",\"direction\":\"In\",\"source\":\"Local\",\"enabled\":true}]}";
        const string next =
            "{\"rules\":[" +
            "{\"name\":\"filter/INPUT\",\"action\":\"Allow\",\"direction\":\"In\",\"source\":\"Local\",\"enabled\":true}," +
            "{\"name\":\"mkfw/input\",\"action\":\"Block\",\"direction\":\"In\",\"source\":\"MkFw\",\"profileOrZone\":\"mkfw\",\"protocol\":\"TCP\",\"localPorts\":\"22,9090\",\"extra\":\"mkfw:host:1\",\"enabled\":true}," +
            "{\"name\":\"MKFW x\",\"group\":\"MKFW\",\"action\":\"Block\",\"direction\":\"In\",\"source\":\"MkFw\",\"protocol\":\"TCP\",\"localPorts\":\"1-21\",\"enabled\":true}" +
            "]}";
        var diff = RuleDiff.Compare(prev, next);
        Assert.Equal(0, diff.Added);
        Assert.True(diff.IsEmpty);

        var dto = new MkFw.Contracts.Agent.FirewallRuleDto
        {
            Name = "mkfw/input",
            Action = "Block",
            Direction = "In",
            Protocol = "TCP",
            LocalPorts = "22,9090",
            ProfileOrZone = "mkfw",
            Source = "MkFw",
            Extra = "mkfw:host:1",
        };
        var desc = FirewallRuleDescribe.Describe(dto);
        Assert.Contains("порты 22,9090", desc, StringComparison.Ordinal);
        Assert.DoesNotContain("{\"set\"", desc, StringComparison.Ordinal);
        Assert.Contains("MK FW", desc, StringComparison.Ordinal);
    }

    [Fact]
    public void Nft_parser_formats_dport_set()
    {
        var formatted = MkFw.Agent.Monitoring.NftJsonParser.FormatDportObject("{\"set\":[22,9090]}");
        Assert.Equal("22,9090", formatted);
    }

    [Fact]
    public void Builder_mgmt_tcp_ports_do_not_open_udp()
    {
        var compiled = DesiredStateCompiler.Compile(new CompileInput
        {
            InboundDefault = InboundDefaultKind.DenyEverywhere,
            HostRules = [],
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["22", "3389"],
            OwnSubnets = [],
        });
        Assert.True(compiled.Ok, compiled.ErrorRu);

        var rules = WindowsRuleSetBuilder.Build(compiled.Rules);
        var udp = rules.Where(r => r.Protocol == "UDP" && r.Action == "Block").ToList();
        Assert.NotEmpty(udp);
        Assert.All(udp, r => Assert.Equal("1-65535", r.LocalPorts));

        var expectedTcp = PortSet.All();
        expectedTcp.ExceptWith(PortSet.FromTokens(["22", "3389"]));
        var tcp = rules.Where(r => r.Protocol == "TCP" && r.Action == "Block").ToList();
        Assert.Contains(tcp, r => r.LocalPorts == expectedTcp.ToRangesString());
    }

    [Fact]
    public void RangeMath_tcp_mgmt_carve_leaves_udp_full()
    {
        var deny = new CompiledFirewallRule
        {
            Kind = "inbound-default",
            Priority = -50,
            Direction = "In",
            Action = "Deny",
            Protocol = "Any",
            Family = "ipv4",
        };
        var addrs = IpRangeSet.Any(System.Net.Sockets.AddressFamily.InterNetwork);
        var mgmt = PortSet.FromTokens(["22", "3389"]);
        var tcp = RangeMath.BuildTcpBlockPorts(deny, [], mgmt, true, new Dictionary<string, IpRangeSet>(), "ipv4", addrs);
        var udp = RangeMath.BuildUdpBlockPorts(deny, []);
        Assert.False(tcp.Contains(22));
        Assert.False(tcp.Contains(3389));
        Assert.Equal(65535, udp.Count);
        Assert.Equal("1-65535", udp.ToRangesString());
    }

    [Fact]
    public void Uwp_package_display_name_humanizes_without_ms_resource()
    {
        const string raw =
            "@{MicrosoftWindows.Client.Core_cw5n1h2txyewy?ms-resource://Windows.UI/CommonName}";
        Assert.Equal(
            "Microsoft Windows Client Core",
            FirewallRuleFilters.FormatPackageDisplayName(raw));
        Assert.Equal(
            "Microsoft Windows Client Core",
            FirewallRuleFilters.FormatPackageDisplayName("MicrosoftWindows.Client.Core"));
        Assert.Equal(
            "Microsoft Windows Calculator",
            FirewallRuleFilters.FormatPackageDisplayName("Microsoft.WindowsCalculator_8wekyb3d8bbwe"));

        var uwp = new MkFw.Contracts.Agent.FirewallRuleDto
        {
            Name = raw,
            Direction = "In",
            Action = "Allow",
            Package = "MicrosoftWindows.Client.Core_cw5n1h2txyewy",
        };
        Assert.True(FirewallRuleFilters.IsAppPackageRule(uwp));
        Assert.True(FirewallRuleFilters.IsAppOrContainerRule(uwp));

        var plain = new MkFw.Contracts.Agent.FirewallRuleDto
        {
            Name = "Remote Desktop",
            Direction = "In",
            Action = "Allow",
        };
        Assert.False(FirewallRuleFilters.IsAppPackageRule(plain));
    }

    private static DesiredStateDto SampleDesired(long version, string hash)
    {
        var compiled = DesiredStateCompiler.Compile(new CompileInput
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
                    Ports = "22",
                    RemoteAddresses = "10.0.0.0/24",
                    Enabled = true,
                },
            ],
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["22", "3389"],
            OwnSubnets = ["10.0.0.0/24"],
        });
        Assert.True(compiled.Ok, compiled.ErrorRu);
        return new DesiredStateDto
        {
            SchemaVersion = 2,
            Version = version,
            Hash = hash,
            ConfirmWindowSeconds = 30,
            Rules = compiled.Rules,
        };
    }

    private static string TempDir()
    {
        var d = Path.Combine(Path.GetTempPath(), "mkfw-stage4-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        return d;
    }

    private static void TryDelete(string dir)
    {
        try { Directory.Delete(dir, true); } catch { /* */ }
    }

    private sealed class ConfirmHandler(bool ok) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(ok ? HttpStatusCode.OK : HttpStatusCode.RequestTimeout));
    }

    private sealed class FakeWindowsFirewall : IWindowsFirewall
    {
        public bool LocalRulesBlockedByGpo { get; set; }
        public string? GpoBlockReasonRu { get; set; }
        public List<WindowsFirewallRuleSpec> MkFwRules { get; } = [];
        public List<WindowsFirewallRuleSpec> ForeignRules { get; } = [];
        public List<WindowsProfileState> Profiles { get; set; } =
        [
            new()
            {
                Name = "Domain", ProfileBit = 1, Enabled = false,
                DefaultInbound = "Allow", DefaultOutbound = "Allow",
            },
            new()
            {
                Name = "Private", ProfileBit = 2, Enabled = false,
                DefaultInbound = "Allow", DefaultOutbound = "Allow",
            },
            new()
            {
                Name = "Public", ProfileBit = 4, Enabled = false,
                DefaultInbound = "Allow", DefaultOutbound = "Allow",
            },
        ];

        public int TransparentEnableCalls { get; private set; }
        public int SetProfilesCalls { get; private set; }
        public int RemoveCalls { get; private set; }

        public IReadOnlyList<WindowsProfileState> GetProfiles() => Profiles;

        public void SetProfiles(IReadOnlyList<WindowsProfileState> profiles)
        {
            SetProfilesCalls++;
            Profiles = profiles.ToList();
        }

        public void ApplyTransparentEnable(IReadOnlyList<WindowsProfileState> current)
        {
            TransparentEnableCalls++;
            foreach (var p in Profiles)
            {
                // как ComWindowsFirewall: только выключенный профиль
                if (!p.Enabled)
                {
                    p.Enabled = true;
                    p.DefaultInbound = "Allow";
                    p.DefaultOutbound = "Allow";
                }
            }
        }

        public IReadOnlyList<WindowsFirewallRuleSpec> ListMkFwRules() => MkFwRules.ToList();

        public void ReplaceMkFwRules(IReadOnlyList<WindowsFirewallRuleSpec> rules)
        {
            MkFwRules.Clear();
            MkFwRules.AddRange(rules);
        }

        public void RemoveMkFwRules()
        {
            RemoveCalls++;
            MkFwRules.Clear();
        }

        public bool AnyProfileDefaultInboundBlock() =>
            Profiles.Any(p => string.Equals(p.DefaultInbound, "Block", StringComparison.OrdinalIgnoreCase));
    }
}
