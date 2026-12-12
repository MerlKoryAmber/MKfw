using System.Net;
using System.Text.Json;
using MkFw.Agent.Monitoring;
using MkFw.Contracts.Agent;

namespace MkFw.Tests;

public sealed class MonitoringParserTests
{
    /// <summary>Лаба 13.12: docker через iptables-nft — в nft -j у DNAT нет адреса; берём из iptables-save -t nat.</summary>
    [Fact]
    public void Container_dnat_parsed_from_iptables_save_and_loopback_skipped()
    {
        const string save = """
            *nat
            :DOCKER - [0:0]
            -A DOCKER -i br-82c87a14d65a -j RETURN
            -A DOCKER ! -i br-82c87a14d65a -p tcp -m tcp --dport 53 -j DNAT --to-destination 172.19.0.4:53
            -A DOCKER ! -i br-82c87a14d65a -p udp -m udp --dport 53 -j DNAT --to-destination 172.19.0.4:53
            -A DOCKER -d 127.0.0.1/32 ! -i br-82c87a14d65a -p tcp -m tcp --dport 5380 -j DNAT --to-destination 172.19.0.4:5380
            -A DOCKER ! -i br-0f00 -p tcp -m tcp --dport 9080 -j DNAT --to-destination 172.18.0.3:80
            -A DOCKER ! -i br-0f00 -p tcp -m tcp --dport 8443 -j DNAT --to-destination [fd00::3]:443
            COMMIT
            """;
        const string nftXt = """
            {"nftables":[{"rule":{"family":"ip","table":"nat","chain":"DOCKER","expr":[
              {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":53}},
              {"xt":{"type":"target","name":"DNAT"}}]}}]}
            """;

        Assert.Empty(MkFw.Contracts.Apply.ContainerDnatParser.Parse(nftXt));
        var maps = MkFw.Contracts.Apply.ContainerDnatParser.Merge(
            MkFw.Contracts.Apply.ContainerDnatParser.Parse(nftXt),
            MkFw.Contracts.Apply.ContainerDnatParser.ParseIptablesSave(save));
        var got = maps.Select(m => $"{m.Protocol} {m.HostPort}->{m.ContainerAddress}:{m.ContainerPort}").ToList();
        Assert.Equal(
            ["tcp 53->172.19.0.4:53", "tcp 8443->fd00::3:443", "tcp 9080->172.18.0.3:80", "udp 53->172.19.0.4:53"],
            got);
    }

    [Fact]
    public void State_hash_changes_with_container_ports()
    {
        var ports = new[] { new ListeningPortDto { Protocol = "TCP", Address = "0.0.0.0", Port = 22 } };
        var map = new ContainerPortMapDto { Protocol = "tcp", HostPort = 9080, ContainerAddress = "172.18.0.3", ContainerPort = 80 };
        Assert.NotEqual(
            StateHashes.PortsAndInterfaces(ports, [], []),
            StateHashes.PortsAndInterfaces(ports, [], [map]));
    }

    /// <summary>Лаба 12.12: интерфейсы не входили в хэш → после обновления агента «своя подсеть» не доходила до сервера.</summary>
    [Fact]
    public void State_hash_changes_with_interfaces_but_not_with_container_bridges()
    {
        var ports = new[] { new ListeningPortDto { Protocol = "TCP", Address = "0.0.0.0", Port = 22 } };
        var eth = new HostInterfaceDto { Name = "ens192", Address = "192.168.0.188", PrefixLength = 24 };
        var bridge = new HostInterfaceDto { Name = "docker0", Address = "172.17.0.1", PrefixLength = 16 };

        var none = StateHashes.PortsAndInterfaces(ports, []);
        var withEth = StateHashes.PortsAndInterfaces(ports, [eth]);
        var withEthAndBridge = StateHashes.PortsAndInterfaces(ports, [bridge, eth]);

        Assert.NotEqual(none, withEth);
        Assert.Equal(withEth, withEthAndBridge);
    }

    [Theory]
    [InlineData("1", "Local")] // WMI: Local = 1 (на win102 все 464 правила — 1; раньше ошибочно «GPO»)
    [InlineData("2", "Gpo")]
    [InlineData("GroupPolicy", "Gpo")]
    [InlineData("0", "Other")]
    [InlineData("6", "Other")]
    public void Windows_policy_store_source_maps_wmi_numbers(string raw, string expected)
        => Assert.Equal(expected, PolicyStoreSource.Map(raw));

    [Fact]
    public void ProcNet_tcp_line_parses_local_and_inode()
    {
        // 0100007F:1F90 = 127.0.0.1:8080; state 0A = LISTEN; inode 12345
        var content = """
            sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
             0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
            """;
        var rows = ProcNetParser.Parse(content, "TCP");
        Assert.Single(rows);
        Assert.Equal(IPAddress.Parse("127.0.0.1"), rows[0].LocalAddress);
        Assert.Equal(8080, rows[0].LocalPort);
        Assert.Equal(0x0A, rows[0].State);
        Assert.Equal(12345ul, rows[0].Inode);
    }

    [Fact]
    public void Nft_json_extracts_rules()
    {
        var json = """
            {"nftables":[
              {"table":{"family":"ip","name":"filter"}},
              {"chain":{"family":"ip","table":"filter","name":"INPUT"}},
              {"rule":{"family":"ip","table":"filter","chain":"INPUT","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}}
            ]}
            """;
        var payload = NftJsonParser.Parse(json);
        Assert.NotEmpty(payload.Rules!);
        Assert.Contains(payload.Rules!, r => r.Action == "Allow");
        Assert.Equal(json, payload.RawText);
    }

    [Fact]
    public void Iptables_save_parses_accept()
    {
        var text = """
            *filter
            :INPUT ACCEPT [0:0]
            -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
            COMMIT
            """;
        var payload = IptablesSaveParser.Parse(text);
        Assert.Contains(payload.Rules!, r => r.Action == "Allow" && r.LocalPorts == "22");
    }

    [Fact]
    public void Conntrack_netlink_fixture_parses()
    {
        var bytes = ConntrackNetlinkParser.BuildTestMessageV4(
            destroy: false,
            proto: ConntrackNetlinkParser.IpProtoTcp,
            src: IPAddress.Parse("10.0.0.5"),
            srcPort: 50100,
            dst: IPAddress.Parse("10.0.0.1"),
            dstPort: 443);
        Assert.True(ConntrackNetlinkParser.TryParseMessage(bytes, out var evt));
        Assert.NotNull(evt);
        Assert.False(evt!.IsDestroy);
        Assert.Equal("TCP", evt.Protocol);
        Assert.Equal(IPAddress.Parse("10.0.0.5"), evt.Src);
        Assert.Equal(50100, evt.SrcPort);
        Assert.Equal(IPAddress.Parse("10.0.0.1"), evt.Dst);
        Assert.Equal(443, evt.DstPort);
    }

    [Fact]
    public void Stable_hash_same_after_rule_reorder()
    {
        var a = new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto { Name = "b", Direction = "In", Action = "Allow", Protocol = "TCP", LocalPorts = "80" },
                new FirewallRuleDto { Name = "a", Direction = "In", Action = "Block", Protocol = "TCP", LocalPorts = "22" },
            ],
        };
        var b = new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto { Name = "a", Direction = "In", Action = "Block", Protocol = "TCP", LocalPorts = "22" },
                new FirewallRuleDto { Name = "b", Direction = "In", Action = "Allow", Protocol = "TCP", LocalPorts = "80" },
            ],
        };
        Assert.Equal(StateHasher.RulesHash(a), StateHasher.RulesHash(b));
        Assert.NotEqual(
            StateHasher.RulesHash(a),
            StateHasher.RulesHash(new FirewallPayload
            {
                Rules = [new FirewallRuleDto { Name = "a", Direction = "In", Action = "Allow", LocalPorts = "22" }],
            }));
    }

    [Fact]
    public void RuleDiff_enabled_toggle_is_changed_not_add_remove()
    {
        var oldJson = """{"rules":[{"name":"r1","direction":"In","action":"Allow","enabled":true,"protocol":"TCP","localPorts":"22"}]}""";
        var newJson = """{"rules":[{"name":"r1","direction":"In","action":"Allow","enabled":false,"protocol":"TCP","localPorts":"22"}]}""";
        var diff = MkFw.Server.Agents.Monitoring.RuleDiff.Compare(oldJson, newJson);
        Assert.Equal(0, diff.Added);
        Assert.Equal(0, diff.Removed);
        Assert.Equal(1, diff.Changed);
        Assert.False(diff.IsEmpty);
        var line = Assert.Single(diff.DescriptionsRu);
        Assert.Contains("включено → выключено", line, StringComparison.Ordinal);
        Assert.StartsWith("~ r1:", line, StringComparison.Ordinal);
    }

    [Fact]
    public void RuleDiff_shows_source_and_ports_field_changes()
    {
        var oldJson = """{"rules":[{"name":"web","direction":"In","action":"Allow","enabled":true,"protocol":"TCP","localPorts":"80","source":"Gpo"}]}""";
        var newJson = """{"rules":[{"name":"web","direction":"In","action":"Allow","enabled":true,"protocol":"TCP","localPorts":"80,443","source":"Local"}]}""";
        var diff = MkFw.Server.Agents.Monitoring.RuleDiff.Compare(oldJson, newJson);
        Assert.Equal(0, diff.Added);
        Assert.Equal(0, diff.Removed);
        Assert.Equal(1, diff.Changed);
        var line = Assert.Single(diff.DescriptionsRu);
        Assert.Contains("источник: GPO → локальное", line, StringComparison.Ordinal);
        Assert.Contains("порты: 80 → 80,443", line, StringComparison.Ordinal);
    }

    [Fact]
    public void Ports_hash_includes_pid_order_independent()
    {
        ListeningPortDto[] a =
        [
            new() { Protocol = "TCP", Address = "0.0.0.0", Port = 80, Pid = 2, ProcessName = "b" },
            new() { Protocol = "TCP", Address = "0.0.0.0", Port = 80, Pid = 1, ProcessName = "a" },
        ];
        ListeningPortDto[] b =
        [
            new() { Protocol = "TCP", Address = "0.0.0.0", Port = 80, Pid = 1, ProcessName = "a" },
            new() { Protocol = "TCP", Address = "0.0.0.0", Port = 80, Pid = 2, ProcessName = "b" },
        ];
        Assert.Equal(StateHasher.PortsHash(a), StateHasher.PortsHash(b));
    }
}
