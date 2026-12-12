using System.Net;
using System.Net.Http;
using MkFw.Agent.Apply;
using MkFw.Agent.Monitoring;
using MkFw.Contracts.Apply;

namespace MkFw.Tests;

public class Stage3Round5Tests
{
    [Fact]
    public void Nft_builder_host_rules_and_container_ports()
    {
        var rules = new List<CompiledFirewallRule>
        {
            new()
            {
                Kind = "server", Priority = ApplyConstants.PriorityServer, Direction = "In", Action = "Allow",
                Protocol = "Any", RemoteAddress = "10.0.0.5", Family = "ipv4",
            },
            new()
            {
                Kind = "management", Priority = ApplyConstants.PriorityManagement, Direction = "In", Action = "Allow",
                Protocol = "Tcp", Port = "22", RemoteAddress = "10.0.0.5/32", Family = "ipv4",
            },
            new()
            {
                Kind = "host", Priority = -1000, Direction = "In", Action = "Allow",
                Protocol = "Tcp", Port = "80", Family = "ipv4",
            },
            new()
            {
                Kind = "host", Priority = -1000, Direction = "In", Action = "Allow",
                Protocol = "Tcp", Port = "443", Family = "ipv4",
            },
            new()
            {
                Kind = "inbound-default", Priority = ApplyConstants.PriorityInboundDefault, Direction = "In",
                Action = "Deny", Protocol = "Any", Family = "ipv4",
            },
        };
        var maps = new List<ContainerPortMap>
        {
            new() { Protocol = "tcp", HostPort = 9080, ContainerAddress = "172.18.0.3", ContainerPort = 80 },
            new() { Protocol = "tcp", HostPort = 80, ContainerAddress = "172.18.0.4", ContainerPort = 80 },
        };

        var text = NftRulesetBuilder.Build(rules, maps);
        Assert.Contains("table inet mkfw", text, StringComparison.Ordinal);
        Assert.Contains("delete table inet mkfw", text, StringComparison.Ordinal);
        Assert.Contains("chain input", text, StringComparison.Ordinal);
        Assert.Contains("chain prerouting", text, StringComparison.Ordinal);
        Assert.Contains("priority filter - 10", text, StringComparison.Ordinal);
        Assert.Contains("priority dstnat - 10", text, StringComparison.Ordinal);
        Assert.Contains("iifname \"lo\" accept", text, StringComparison.Ordinal);
        Assert.Contains("ct state established,related accept", text, StringComparison.Ordinal);
        Assert.Contains("ip saddr 10.0.0.5", text, StringComparison.Ordinal);
        // лаба 13.12: сервер — только ответы, не «accept всё с адреса сервера»
        Assert.Contains("ip saddr 10.0.0.5 ct state established,related accept comment \"mkfw:server:", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ip saddr 10.0.0.5 accept", text, StringComparison.Ordinal);
        // мосты пользовательских сетей docker не попадают под правила портов контейнеров
        Assert.Contains("iifname != \"br-*\"", text, StringComparison.Ordinal);
        Assert.Contains("dport { 80, 443 }", text, StringComparison.Ordinal);
        Assert.Contains("comment \"mkfw:", text, StringComparison.Ordinal);
        Assert.Contains("fib daddr type local", text, StringComparison.Ordinal);
        // prerouting: порт 80 из DNAT + allow host
        Assert.Contains("dport 80", text, StringComparison.Ordinal);
        Assert.Contains("drop comment", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Guard_adds_server_accept_and_rejects_without_addresses()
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

        var empty = new ServerAccessGuard.ServerEndpoint([], 8444, false);
        var bad = ServerAccessGuard.EnsureServerAccess(compiled.Rules, empty);
        Assert.False(bad.Ok);

        var server = new ServerAccessGuard.ServerEndpoint([IPAddress.Parse("10.0.0.10")], 8444, false);
        var guard = ServerAccessGuard.EnsureServerAccess(compiled.Rules, server);
        Assert.True(guard.Ok, guard.ErrorRu);
        Assert.Contains(guard.AugmentedRules, r => r.Kind == "server" && r.RemoteAddress == "10.0.0.10");
        Assert.Equal(ApplyConstants.PriorityServer, guard.AugmentedRules.Min(r => r.Priority));
    }

    [Fact]
    public void Guard_rejects_set_that_denies_server_address()
    {
        var rules = new List<CompiledFirewallRule>
        {
            new()
            {
                Kind = "host", Priority = ApplyConstants.PriorityServer, Direction = "In", Action = "Deny",
                Protocol = "Any", RemoteAddress = "10.0.0.10", Family = "ipv4",
            },
        };
        var server = new ServerAccessGuard.ServerEndpoint([IPAddress.Parse("10.0.0.10")], 8444, false);
        var guard = ServerAccessGuard.EnsureServerAccess(rules, server);
        Assert.False(guard.Ok);
        Assert.Contains("сервер", guard.ErrorRu!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Nft_commit_confirm_and_rollback_on_fake()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var store = new AppliedRulesStore(dir);
            var applier = new NftApplier(fake, store, new FakeFirewallCmd());
            var desired = SampleDesired(1, "abc");

            var outcome = await applier.ApplyAsync(
                desired, "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(true)) { BaseAddress = new Uri("https://10.0.0.5:8444/") },
                containerPorts: [],
                ct: CancellationToken.None);

            Assert.Equal(nameof(ApplyResultStatus.Applied), outcome.Status);
            Assert.Contains(fake.ApplyScripts, s => s.Contains("table inet mkfw", StringComparison.Ordinal));
            Assert.False(string.IsNullOrWhiteSpace(store.Load().NftRuleset));

            fake.ApplyScripts.Clear();
            var outcome2 = await applier.ApplyAsync(
                SampleDesired(2, "def"), "Enforce", "https://10.0.0.5:8444/", dir,
                () => new HttpClient(new ConfirmHandler(false)) { BaseAddress = new Uri("https://10.0.0.5:8444/") },
                containerPorts: [],
                ct: CancellationToken.None);

            Assert.Equal(nameof(ApplyResultStatus.RolledBack), outcome2.Status);
            Assert.True(fake.ApplyScripts.Count >= 2); // apply new + restore previous
            Assert.Equal(1, store.Load().Version);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void Startup_restores_confirmed_table_monitor_clears()
    {
        var fake = new FakeNftCmd { Available = true };
        var dir = TempDir();
        try
        {
            var store = new AppliedRulesStore(dir);
            store.Save(AppliedRulesStore.FromNft(3, "h", "table inet mkfw\ndelete table inet mkfw\ntable inet mkfw { }\n"));
            var applier = new NftApplier(fake, store, new FakeFirewallCmd());
            applier.RestoreConfirmedAtStartup();
            Assert.Contains(fake.ApplyScripts, s => s.Contains("table inet mkfw", StringComparison.Ordinal));

            fake.ApplyScripts.Clear();
            fake.DeleteCalls = 0;
            var cleared = applier.ClearAll();
            Assert.Equal(nameof(ApplyResultStatus.Cleared), cleared.Status);
            Assert.Equal(1, fake.DeleteCalls);
            Assert.Equal(AppliedRulesStore.LoadStatus.Missing, store.TryLoad().Status);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void Legacy_cleanup_removes_rich_without_reload()
    {
        var fw = new FakeFirewallCmd { FirewalldRunning = true, Policies = ["mkfw-forward"] };
        var cleanup = new LegacyFirewalldCleanup(fw);
        var snap = new AppliedRulesStore.Snapshot
        {
            DefaultZone = "public",
            ZoneRichRules = ["rule family=\"ipv4\" accept"],
            ForwardRichRules = ["rule family=\"ipv4\" drop"],
            ForwardPolicyPresent = true,
        };
        cleanup.CleanupIfNeeded(snap);
        Assert.Contains(fw.Calls, c => c.Any(a => a.StartsWith("--remove-rich-rule=", StringComparison.Ordinal)));
        Assert.Contains(fw.Calls, c => c.Any(a => a == "--delete-policy=mkfw-forward"));
        Assert.DoesNotContain(fw.Calls, c => c.Any(a => a == "--reload"));
        Assert.Empty(snap.ZoneRichRules);
        Assert.False(snap.ForwardPolicyPresent);
    }

    [Fact]
    public void Whitelist_forbids_reload_and_allows_nft()
    {
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--reload"]));
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd",
            ["--zone=public", "--add-rich-rule=rule accept"]));
        Assert.True(AllowedAgentCommands.IsAllowed("firewall-cmd",
            ["--zone=public", "--remove-rich-rule=rule accept"]));
        Assert.True(AllowedAgentCommands.IsAllowed("firewall-cmd",
            ["--permanent", "--delete-policy=mkfw-forward"]));
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd",
            ["--permanent", "--new-policy=mkfw-forward"]));

        Assert.True(AllowedAgentCommands.IsAllowed("nft", ["-f", "-"]));
        Assert.True(AllowedAgentCommands.IsAllowed("nft", ["-j", "list", "table", "inet", "mkfw"]));
        Assert.True(AllowedAgentCommands.IsAllowed("nft", ["delete", "table", "inet", "mkfw"]));
        Assert.True(AllowedAgentCommands.IsAllowed("nft", ["--version"]));
        Assert.True(AllowedAgentCommands.IsAllowed("nft", ["-j", "list", "ruleset"]));
    }

    [Fact]
    public void Agent_source_has_no_reload_runtime_to_permanent_modprobe_lab_ip()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "MkFw.Agent"));
        Assert.True(Directory.Exists(root), root);
        foreach (var file in Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("--runtime-to-permanent", text, StringComparison.Ordinal);
            Assert.DoesNotContain("modprobe", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("192.168", text, StringComparison.Ordinal);
            // --reload только в комментариях «запрещён» / «без --reload»
            if (text.Contains("--reload", StringComparison.Ordinal))
            {
                Assert.True(
                    text.Contains("запрещ", StringComparison.OrdinalIgnoreCase)
                    || text.Contains("без --reload", StringComparison.OrdinalIgnoreCase),
                    file);
            }
        }
    }

    [Fact]
    public void Dbus_backend_optional_defaults()
    {
        Assert.Equal("nftables", FirewalldDBusCollector.ResolveBackendOrDefault(null, null));
        Assert.Equal("iptables", FirewalldDBusCollector.ResolveBackendOrDefault(null, "iptables"));
        Assert.Equal("nftables", FirewalldDBusCollector.ResolveBackendOrDefault("nftables", "iptables"));
    }

    [Fact]
    public void Nft_json_parser_marks_mkfw_table()
    {
        const string json = """
            {"nftables":[
              {"table":{"family":"inet","name":"mkfw"}},
              {"chain":{"family":"inet","table":"mkfw","name":"input"}},
              {"rule":{"family":"inet","table":"mkfw","chain":"input","comment":"mkfw:host:1","expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},
                {"accept":null}
              ]}}
            ]}
            """;
        var payload = NftJsonParser.Parse(json);
        Assert.Contains(payload.Rules!, r => r.Source == "MkFw");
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
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-r5-" + Guid.NewGuid().ToString("N"));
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
        public string CurrentTableJson { get; set; } = "";

        public bool IsAvailable() => Available;

        public (int ExitCode, string Stdout, string Stderr) ApplyFile(string nftScript, TimeSpan timeout)
        {
            ApplyScripts.Add(nftScript);
            CurrentTableJson = "{\"nftables\":[]}";
            return (0, "", "");
        }

        public string ListMkFwTableJson(TimeSpan timeout) => CurrentTableJson;

        public (int ExitCode, string Stdout, string Stderr) DeleteMkFwTable(TimeSpan timeout)
        {
            DeleteCalls++;
            CurrentTableJson = "";
            return (0, "", "");
        }

        public string ListRulesetJson(TimeSpan timeout) => "{\"nftables\":[]}";
    }

    private sealed class FakeFirewallCmd : IFirewallCmd
    {
        public bool FirewalldRunning { get; set; }
        public List<string> Policies { get; set; } = [];
        public List<string[]> Calls { get; } = [];

        public (int ExitCode, string Stdout, string Stderr) Run(IReadOnlyList<string> args, TimeSpan timeout)
        {
            Calls.Add(args.ToArray());
            if (args is ["--state"])
            {
                return FirewalldRunning ? (0, "running\n", "") : (1, "not running\n", "");
            }

            if (args.Count > 0 && args[0] == "--get-default-zone")
            {
                return (0, "public\n", "");
            }

            if (args is ["--get-policies"])
            {
                return (0, string.Join(' ', Policies) + "\n", "");
            }

            if (args.Any(a => a.StartsWith("--delete-policy=", StringComparison.Ordinal)))
            {
                var name = args.First(a => a.StartsWith("--delete-policy=", StringComparison.Ordinal))["--delete-policy=".Length..];
                Policies.RemoveAll(p => string.Equals(p, name, StringComparison.Ordinal));
            }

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
