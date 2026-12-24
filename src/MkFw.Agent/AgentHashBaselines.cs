using MkFw.Agent.Monitoring;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

namespace MkFw.Agent;

/// <summary>Эталоны хешей, снятые с агента 0.13.8 до перехода на source-gen (24.12.2026 МСК).</summary>
public static class AgentHashBaselines
{
    public const string RulesEmpty = "da506c8a9c8a9f31aa00eaeef23d49764b9ace97158a1a0a7aa628e6d446b0fb";
    public const string RulesNull = "da506c8a9c8a9f31aa00eaeef23d49764b9ace97158a1a0a7aa628e6d446b0fb";
    public const string PortsEmpty = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";
    public const string PortsIfacesEmpty = "126e85b71b406f82f6c1414b18e8c0d40848b839d76084659d50c12ec33253fb";
    public const string PortsIfacesNull = "126e85b71b406f82f6c1414b18e8c0d40848b839d76084659d50c12ec33253fb";
    public const string RulesCyrNulls = "4b1f1f44984fa5b64408dc2b2dcdb98a6d0bee27c0daab5355ef0a111ba550b2";
    public const string PortsCyrNulls = "c4c39f4db0efbae5f8f79c4911e01025a0cabb2dc98e08d64092aab3075c563e";
    public const string PortsIfacesContainers = "e9f66463cd6ada4360b59f5f156203e72f3c035b49b5f04ac234a3a0f6631409";
    public const string DesiredState = "a9378431416ee340c4239455927c2b79026137f5379c5c407bd135d159077b9a";

    public static IReadOnlyList<(string Name, string Actual, string Expected)> All()
    {
        var rules = SampleRules();
        var ports = SamplePorts();
        var ifaces = SampleIfaces();
        var cports = SampleContainerPorts();
        return
        [
            ("rules_empty", StateHasher.RulesHash(new FirewallPayload { Rules = [] }), RulesEmpty),
            ("rules_null_rules", StateHasher.RulesHash(new FirewallPayload { Rules = null, RawText = null, DetailJson = null }), RulesNull),
            ("ports_empty", StateHasher.PortsHash([]), PortsEmpty),
            ("ports_ifaces_empty", StateHasher.PortsAndInterfaces([], [], []), PortsIfacesEmpty),
            ("ports_ifaces_null", StateHasher.PortsAndInterfaces(null, null, null), PortsIfacesNull),
            ("rules_cyr_nulls", StateHasher.RulesHash(rules), RulesCyrNulls),
            ("ports_cyr_nulls", StateHasher.PortsHash(ports), PortsCyrNulls),
            ("ports_ifaces_containers", StateHasher.PortsAndInterfaces(ports, ifaces, cports), PortsIfacesContainers),
            ("desired_state", StateHasher.Hash(SampleDesired(), AgentHashJsonContext.Default.DesiredStateDto), DesiredState),
        ];
    }

    public static FirewallPayload SampleRules() => new()
    {
        Rules =
        [
            new FirewallRuleDto
            {
                Name = "разрешить-ssh",
                Group = "MKFW",
                Direction = "In",
                Action = "Allow",
                Enabled = true,
                Protocol = "TCP",
                LocalPorts = "22",
                RemoteAddresses = "10.0.0.0/8",
                Source = "MkFw",
                Extra = "кириллица",
            },
            new FirewallRuleDto
            {
                Name = "block-web",
                Direction = "In",
                Action = "Block",
                Enabled = false,
                Protocol = "TCP",
                LocalPorts = "80,443",
                RemotePorts = null,
                LocalAddresses = null,
                Application = null,
                Service = null,
                Package = null,
                ProfileOrZone = "public",
                Source = "Local",
            },
        ],
        RawText = "таблица\nправило",
        DetailJson = "{\"defaultZone\":\"public\",\"note\":\"тест\"}",
    };

    public static ListeningPortDto[] SamplePorts() =>
    [
        new() { Protocol = "TCP", Address = "0.0.0.0", Port = 443, ProcessName = "nginx", ProcessPath = "/usr/sbin/nginx", Service = "nginx", Pid = 12 },
        new() { Protocol = "UDP", Address = "::", Port = 53, ProcessName = null, ProcessPath = null, Service = null, Pid = null },
    ];

    public static HostInterfaceDto[] SampleIfaces() =>
    [
        new() { Name = "eth0", Address = "10.0.0.5", PrefixLength = 24 },
        new() { Name = "lo", Address = "127.0.0.1", PrefixLength = 8 },
    ];

    public static ContainerPortMapDto[] SampleContainerPorts() =>
    [
        new() { Protocol = "TCP", HostPort = 8080, ContainerAddress = "10.88.0.2", ContainerPort = 80 },
        new() { Protocol = "UDP", HostPort = 5353, ContainerAddress = "10.88.0.3", ContainerPort = 53 },
    ];

    public static DesiredStateDto SampleDesired() => new()
    {
        SchemaVersion = 2,
        Version = 7,
        Hash = "abc",
        ConfirmWindowSeconds = 60,
        Rules =
        [
            new CompiledFirewallRule
            {
                Kind = "server",
                Priority = 0,
                Direction = "In",
                Action = "Allow",
                Protocol = "TCP",
                Port = "8444",
                RemoteAddress = "10.0.0.5",
                Comment = "mkfw:server",
                Family = "ipv4",
            },
            new CompiledFirewallRule
            {
                Kind = "host",
                Priority = 100,
                Direction = "In",
                Action = "Block",
                Protocol = "Any",
                Port = null,
                RemoteAddress = null,
                Comment = "запрет",
                Family = "ipv4",
            },
        ],
    };
}
