using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Components.Pages;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

[Collection("Stage5d")]
public class Stage5dRound4Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public Stage5dRound4Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public void MapSelectionState_replaces_ports_on_sync_not_accumulates()
    {
        var state = new MapSelectionState();
        state.SyncFromEdges(
        [
            new MapSideEdge
            {
                Ports =
                [
                    new MapEdgePortDto
                    {
                        Key = "TCP|80", Protocol = "TCP", Port = 80, IsOutbound = false,
                    },
                ],
            },
        ]);
        Assert.Equal(1, state.PortCount);
        state.SyncFromEdges([]);
        Assert.Equal(0, state.PortCount);
    }

    [Fact]
    public void Subnet_label_uses_object_name_and_member_count()
    {
        var objects = new List<NetObject>
        {
            new()
            {
                Id = Guid.NewGuid(),
                Name = "Офис",
                Kind = NetObjectKind.Addresses,
                Value = "192.168.0.0/24",
            },
        };
        var label = ConnectionMapSubnetLabels.ForSubnet("192.168.0.0/24", 16, objects);
        Assert.Equal("Офис\n192.168.0.0/24 · 16 адр.", label);
        Assert.Equal("172.18.0.3", ConnectionMapSubnetLabels.ForSubnet("172.18.0.3", 1, objects));
        // Без объекта панели — CIDR не повторяется во второй строке.
        Assert.Equal("10.5.0.0/24\n7 адр.", ConnectionMapSubnetLabels.ForSubnet("10.5.0.0/24", 7, objects));
    }

    [Fact]
    public async Task Broadcast_classified_per_source_host_subnet()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        await scope.ServiceProvider.GetRequiredService<ISettingsService>()
            .SetAsync(SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);

        var hostA = NewHost("map-bc-a", "192.168.1.10");
        var hostB = NewHost("map-bc-b", "10.50.0.10");
        db.Hosts.AddRange(hostA, hostB);
        db.HostStates.AddRange(State(hostA.Id, "192.168.1.10"), State(hostB.Id, "10.50.0.10"));
        db.NetConnections.Add(Conn(hostA.Id, "Inbound", "TCP", 9, "192.168.1.255", 2));
        db.NetConnections.Add(Conn(hostB.Id, "Inbound", "TCP", 9, "192.168.1.255", 2));
        await db.SaveChangesAsync();

        var graph = await map.BuildAsync(
            new ConnectionMapQuery { Period = SummaryPeriod.Hours24, CollapseGroups = false },
            "admin",
            UserRole.Admin);

        var toService = graph.Edges.Count(e =>
            e.Source == ConnectionMapEndpoint.ServiceId || e.Target == ConnectionMapEndpoint.ServiceId);
        Assert.Equal(1, toService);
    }

    [Fact]
    public async Task Subnet_node_label_from_net_object_in_graph()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var objects = scope.ServiceProvider.GetRequiredService<NetObjectService>();
        await scope.ServiceProvider.GetRequiredService<ISettingsService>()
            .SetAsync(SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);

        await objects.CreateAsync(
            "LabNet", NetObjectKind.Addresses, "10.88.0.0/24", null, "admin", UserRole.Admin);

        var host = NewHost("map-obj-" + Guid.NewGuid().ToString("N")[..6], "10.88.0.5");
        db.Hosts.Add(host);
        db.HostStates.Add(State(host.Id, "10.88.0.5"));
        for (var i = 1; i <= 3; i++)
        {
            db.NetConnections.Add(Conn(host.Id, "Inbound", "TCP", 4000 + i, $"10.88.0.{i + 10}", 5));
        }

        await db.SaveChangesAsync();

        var graph = await map.BuildAsync(
            new ConnectionMapQuery { Period = SummaryPeriod.Hours24, HostId = host.Id, CollapseGroups = false },
            "admin",
            UserRole.Admin);

        var subnet = Assert.Single(graph.Nodes, n => n.Kind == "subnet");
        Assert.StartsWith("LabNet\n", subnet.Label, StringComparison.Ordinal);
        Assert.Contains("10.88.0.0/24", subnet.Label, StringComparison.Ordinal);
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
        AgentVersion = "0.11.5",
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