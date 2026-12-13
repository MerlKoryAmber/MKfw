using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

[Collection("Stage5d")]
public class Stage5dMapTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public Stage5dMapTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public void Public_ip_goes_to_internet_private_to_subnet()
    {
        Assert.True(ConnectionMapEndpoint.IsPublicUnicast(IPAddress.Parse("8.8.8.8")));
        Assert.False(ConnectionMapEndpoint.IsPublicUnicast(IPAddress.Parse("10.1.2.3")));
        Assert.False(ConnectionMapEndpoint.IsPublicUnicast(IPAddress.Parse("192.168.1.1")));
        Assert.False(ConnectionMapEndpoint.IsPublicUnicast(IPAddress.Loopback));
        Assert.True(ConnectionMapEndpoint.IsPrivateOrLocal(IPAddress.Parse("172.16.0.1")));

        var ipToHost = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        var inet = ConnectionMapEndpoint.ResolveRemoteNodeId(
            "1.1.1.1", ipToHost, out var label, out var kind, out var bucket);
        Assert.Equal(ConnectionMapEndpoint.InternetId, inet);
        Assert.Equal("internet", kind);
        Assert.Equal("Интернет", label);
        Assert.Equal("1.1.1.0/24", bucket);

        // Одиночный адрес — сам собой; свёртка набора — в Stage5dRound2Tests.
        var net = ConnectionMapEndpoint.ResolveRemoteNodeId(
            "10.9.8.7", ipToHost, out var nLabel, out var nKind, out _);
        Assert.Equal("net:10.9.8.7", net);
        Assert.Equal("subnet", nKind);
        Assert.Equal("10.9.8.7", nLabel);
    }

    [Fact]
    public void Own_host_ip_resolves_to_host_node()
    {
        var hid = Guid.NewGuid();
        var ipToHost = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase)
        {
            ["10.0.0.8"] = hid,
        };
        var id = ConnectionMapEndpoint.ResolveRemoteNodeId(
            "10.0.0.8", ipToHost, out _, out var kind, out _);
        Assert.Equal(ConnectionMapEndpoint.HostNodeId(hid), id);
        Assert.Equal("host", kind);
    }

    [Fact]
    public async Task Edge_is_pair_not_per_port_and_closing_yellow()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        await settings.SetAsync(
            SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);

        var host = NewHost("map-a-" + Guid.NewGuid().ToString("N")[..6], "10.0.0.21");
        host.Mode = HostMode.Enforce;
        host.ModeInherited = false;
        host.InboundDefault = InboundDefault.DenyOwnSubnet;
        host.InboundDefaultInherited = false;
        db.Hosts.Add(host);
        db.HostStates.Add(State(host.Id, "10.0.0.21"));

        // Два порта с одного источника → одно ребро, два порта внутри.
        db.NetConnections.Add(Conn(host.Id, "Inbound", "TCP", 80, "10.0.0.99", 12));
        db.NetConnections.Add(Conn(host.Id, "Inbound", "TCP", 443, "10.0.0.99", 20));
        // Публичный → Интернет.
        db.NetConnections.Add(Conn(host.Id, "Inbound", "TCP", 8080, "8.8.4.4", 5));
        // Исходящий — как есть.
        db.NetConnections.Add(new NetConnection
        {
            HostId = host.Id,
            Direction = "Outbound",
            Protocol = "TCP",
            LocalPort = 0,
            RemoteAddress = "10.0.0.50",
            RemotePort = 53,
            Process = "dns",
            ConnCount = 3,
            FirstSeenUtc = DateTimeOffset.UtcNow.AddHours(-1),
            LastSeenUtc = DateTimeOffset.UtcNow,
        });
        await db.SaveChangesAsync();

        var graph = await map.BuildAsync(
            new ConnectionMapQuery
            {
                Period = SummaryPeriod.Hours24,
                CollapseGroups = false,
                HostId = host.Id,
            },
            "admin",
            UserRole.Admin);

        Assert.Null(graph.EmptyReasonRu);
        var inEdges = graph.Edges.Where(e => e.Direction == "in").ToList();
        Assert.Contains(inEdges, e => e.Ports.Count >= 2
                                      && e.Ports.Any(p => p.Port == 80)
                                      && e.Ports.Any(p => p.Port == 443));
        Assert.Contains(graph.Nodes, n => n.Kind == "internet");
        Assert.Contains(graph.Nodes, n => n.Kind == "subnet");

        var closing = inEdges.Where(e => e.Closing).ToList();
        Assert.NotEmpty(closing);
        Assert.All(closing, e => Assert.True(e.StateWill == MapLinkState.Denied));

        var outbound = Assert.Single(graph.Edges, e => e.Direction == "out");
        Assert.Equal(MapLinkState.AsIs, outbound.StateNow);
        Assert.Equal(MapLinkState.AsIs, outbound.StateWill);
        Assert.False(outbound.Closing);
        Assert.All(outbound.Ports, p => Assert.True(p.IsOutbound));
    }

    [Fact]
    public async Task Host_to_host_edge_when_remote_is_our_host()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(
            SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);

        var a = NewHost("map-h1-" + Guid.NewGuid().ToString("N")[..6], "10.0.0.31");
        var b = NewHost("map-h2-" + Guid.NewGuid().ToString("N")[..6], "10.0.0.32");
        db.Hosts.AddRange(a, b);
        db.HostStates.AddRange(
            State(a.Id, "10.0.0.31"),
            State(b.Id, "10.0.0.32"));
        db.NetConnections.Add(Conn(a.Id, "Inbound", "TCP", 5432, "10.0.0.32", 9));
        await db.SaveChangesAsync();

        var graph = await map.BuildAsync(
            new ConnectionMapQuery
            {
                Period = SummaryPeriod.Hours24,
                CollapseGroups = false,
                HostId = a.Id,
            },
            "admin",
            UserRole.Admin);

        var edge = Assert.Single(graph.Edges);
        Assert.Equal(ConnectionMapEndpoint.HostNodeId(b.Id), edge.Source);
        Assert.Equal(ConnectionMapEndpoint.HostNodeId(a.Id), edge.Target);
        Assert.DoesNotContain(graph.Nodes, n => n.Kind == "subnet");
    }

    [Fact]
    public async Task Collapse_threshold_and_max_edges_truncation()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(
            SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.MapMaxEdgesKey, "2", "admin", UserRole.Admin);
        try
        {
            var group = new HostGroup
            {
                Id = Guid.NewGuid(),
                Name = "map-g-" + Guid.NewGuid().ToString("N")[..6],
                Order = 10,
                CreatedAtUtc = DateTimeOffset.UtcNow,
            };
            db.HostGroups.Add(group);

            var hosts = new List<Host>();
            for (var i = 0; i < 3; i++)
            {
                var h = NewHost($"map-c{i}-" + Guid.NewGuid().ToString("N")[..4], $"10.0.1.{10 + i}");
                db.Hosts.Add(h);
                db.HostStates.Add(State(h.Id, $"10.0.1.{10 + i}"));
                db.HostGroupMembers.Add(new HostGroupMember
                {
                    HostGroupId = group.Id,
                    HostId = h.Id,
                });
                hosts.Add(h);
            }

            // Разные внешние адреса → несколько рёбер.
            for (var i = 0; i < 5; i++)
            {
                db.NetConnections.Add(Conn(hosts[0].Id, "Inbound", "TCP", 1000 + i, $"10.2.{i}.9", 100 - i));
            }

            await db.SaveChangesAsync();

            var collapsed = await map.BuildAsync(
                new ConnectionMapQuery
                {
                    Period = SummaryPeriod.Hours24,
                    CollapseGroups = true,
                    GroupId = group.Id,
                },
                "admin",
                UserRole.Admin);
            Assert.True(collapsed.CollapseApplied);
            Assert.Contains(collapsed.Nodes, n => n.Kind == "group");

            var capped = await map.BuildAsync(
                new ConnectionMapQuery
                {
                    Period = SummaryPeriod.Hours24,
                    CollapseGroups = false,
                    HostId = hosts[0].Id,
                },
                "admin",
                UserRole.Admin);
            Assert.True(capped.EdgesTruncated);
            Assert.Equal(2, capped.Edges.Count);
            Assert.True(capped.TotalEdgesBeforeCap > 2);
        }
        finally
        {
            await settings.SetAsync(
                SettingRegistry.MapMaxEdgesKey,
                SettingRegistry.MapMaxEdgesDefault.ToString(),
                "admin",
                UserRole.Admin);
        }
    }

    [Fact]
    public async Task Create_rules_permission_readonly_denied()
    {
        using var scope = _factory.Services.CreateScope();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        await Assert.ThrowsAsync<PanelAccessException>(async () =>
            await map.EnsureCanCreateRulesAsync("viewer", UserRole.ReadOnly));

        var graph = await map.BuildAsync(
            new ConnectionMapQuery { Period = SummaryPeriod.Hours24 },
            "viewer",
            UserRole.ReadOnly);
        Assert.False(graph.CanCreateRules);
    }

    private static Host NewHost(string name, string ip) => new()
    {
        Id = Guid.NewGuid(),
        Hostname = name,
        MachineId = Guid.NewGuid().ToString("N"),
        OsFamily = OsFamily.Linux,
        OsName = "Linux",
        OsVersion = "1",
        IpAddresses = $"[\"{ip}\"]",
        AgentVersion = "0.10.0",
        Mode = HostMode.MonitorOnly,
        ModeInherited = false,
        InboundDefault = InboundDefault.AsIs,
        InboundDefaultInherited = true,
        EnrolledAtUtc = DateTimeOffset.UtcNow,
    };

    private static HostState State(Guid hostId, string ip) => new()
    {
        HostId = hostId,
        Backend = "firewalld",
        RulesJson = "{}",
        RulesHash = "x",
        PortsJson = "[]",
        PortsHash = "x",
        InterfacesJson = $$$"""[{"name":"eth0","address":"{{{ip}}}","prefixLength":24}]""",
        CollectedAtUtc = DateTimeOffset.UtcNow,
        ReceivedAtUtc = DateTimeOffset.UtcNow,
    };

    private static NetConnection Conn(
        Guid hostId, string dir, string proto, int localPort, string remote, long count) =>
        new()
        {
            HostId = hostId,
            Direction = dir,
            Protocol = proto,
            LocalPort = localPort,
            RemoteAddress = remote,
            RemotePort = 0,
            Process = "svc",
            ConnCount = count,
            FirstSeenUtc = DateTimeOffset.UtcNow.AddHours(-2),
            LastSeenUtc = DateTimeOffset.UtcNow,
        };
}

[CollectionDefinition("Stage5d", DisableParallelization = true)]
public sealed class Stage5dCollection;
