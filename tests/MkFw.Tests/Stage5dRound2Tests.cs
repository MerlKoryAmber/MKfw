using System.Data.Common;
using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

[Collection("Stage5d")]
public class Stage5dRound2Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public Stage5dRound2Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public void Private_set_collapses_to_slash24_not_single_ip()
    {
        var empty = new Dictionary<string, IReadOnlyList<Guid>>(StringComparer.OrdinalIgnoreCase);
        var collapseMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var ips = new[] { "10.9.8.7", "10.9.8.9", "10.9.8.11" };
        var buckets = SubnetCollapse.Collapse(ips);
        Assert.Single(buckets);
        Assert.Equal("10.9.8.0/24", buckets[0].Display);

        foreach (var ip in ips)
        {
            collapseMap[ip] = buckets[0].Display;
        }

        var id = ConnectionMapEndpoint.ResolveRemoteNodeId(
            "10.9.8.7", empty, collapseMap, out var label, out var kind, out _);
        Assert.Equal("net:10.9.8.0/24", id);
        Assert.Equal("subnet", kind);
        Assert.Equal("10.9.8.0/24", label);

        // Одиночный адрес в своей /24 — сам собой.
        var soloMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["10.1.2.3"] = "10.1.2.3",
        };
        var solo = ConnectionMapEndpoint.ResolveRemoteNodeId(
            "10.1.2.3", empty, soloMap, out var sLabel, out _, out _);
        Assert.Equal("net:10.1.2.3", solo);
        Assert.Equal("10.1.2.3", sLabel);
    }

    [Fact]
    public void Service_linklocal_cgnat_mapped_ipv4()
    {
        Assert.True(ConnectionMapEndpoint.IsServiceAddress(IPAddress.Parse("127.0.0.1")));
        Assert.True(ConnectionMapEndpoint.IsServiceAddress(IPAddress.Parse("224.0.0.251")));
        Assert.True(ConnectionMapEndpoint.IsServiceAddress(IPAddress.Parse("255.255.255.255")));
        Assert.True(ConnectionMapEndpoint.IsLinkLocal(IPAddress.Parse("169.254.10.1")));
        Assert.True(ConnectionMapEndpoint.IsPrivateOrLocal(IPAddress.Parse("100.64.1.2")));
        Assert.False(ConnectionMapEndpoint.IsPublicUnicast(IPAddress.Parse("100.64.1.2")));

        var mapped = IPAddress.Parse("::ffff:10.1.2.3");
        Assert.Equal("10.1.2.3", ConnectionMapEndpoint.UnwrapMapped(mapped).ToString());

        var empty = new Dictionary<string, IReadOnlyList<Guid>>(StringComparer.OrdinalIgnoreCase);
        var svc = ConnectionMapEndpoint.ResolveRemoteNodeId(
            "224.0.0.22", empty, null, out _, out var k1, out _);
        Assert.Equal(ConnectionMapEndpoint.ServiceId, svc);
        Assert.Equal("service", k1);

        var ll = ConnectionMapEndpoint.ResolveRemoteNodeId(
            "169.254.1.1", empty, null, out _, out var k2, out _);
        Assert.Equal(ConnectionMapEndpoint.LinkLocalId, ll);
        Assert.Equal("linklocal", k2);
    }

    [Fact]
    public void Coverage_explicit_deny_beats_asis_inbound()
    {
        var compiled = CompileResult.Success(
            [
                new CompiledFirewallRule
                {
                    Kind = "host",
                    Priority = -500,
                    Direction = "In",
                    Action = "Deny",
                    Protocol = "Tcp",
                    Port = "8080",
                    Family = "ipv4",
                },
            ],
            "h");

        Assert.Equal(
            CoverageMark.WillClose,
            ConnectionCoverage.EvaluateInbound(
                "tcp", 8080, "10.1.2.3", compiled, InboundDefault.AsIs, []));
        Assert.False(ConnectionCoverage.IsAllowed(compiled.Rules, "tcp", 8080, "10.1.2.3"));
    }

    [Fact]
    public void Coverage_slash32_allow_does_not_paint_whole_slash24()
    {
        var compiled = CompileResult.Success(
            [
                new CompiledFirewallRule
                {
                    Kind = "host",
                    Priority = -500,
                    Direction = "In",
                    Action = "Allow",
                    Protocol = "Tcp",
                    Port = "443",
                    RemoteAddress = "10.1.2.9/32",
                    Family = "ipv4",
                },
            ],
            "h");

        Assert.Equal(
            CoverageMark.Covered,
            ConnectionCoverage.EvaluateInbound(
                "tcp", 443, "10.1.2.9", compiled, InboundDefault.DenyOwnSubnet, ["10.1.2.0/24"]));
        Assert.Equal(
            CoverageMark.WillClose,
            ConnectionCoverage.EvaluateInbound(
                "tcp", 443, "10.1.2.3", compiled, InboundDefault.DenyOwnSubnet, ["10.1.2.0/24"]));
    }

    [Fact]
    public void Coverage_port_range_icmp_any()
    {
        var compiled = CompileResult.Success(
            [
                new CompiledFirewallRule
                {
                    Kind = "host",
                    Priority = -500,
                    Direction = "In",
                    Action = "Allow",
                    Protocol = "Tcp",
                    Port = "8000-8010",
                    Family = "ipv4",
                },
                new CompiledFirewallRule
                {
                    Kind = "host",
                    Priority = -499,
                    Direction = "In",
                    Action = "Allow",
                    Protocol = "Icmp",
                    Family = "ipv4",
                },
                new CompiledFirewallRule
                {
                    Kind = "host",
                    Priority = -498,
                    Direction = "In",
                    Action = "Allow",
                    Protocol = "Any",
                    Port = "53",
                    Family = "ipv4",
                },
            ],
            "h");

        Assert.Equal(
            CoverageMark.Covered,
            ConnectionCoverage.EvaluateInbound("tcp", 8005, "8.8.8.8", compiled, InboundDefault.AsIs, []));
        Assert.Equal(
            CoverageMark.None,
            ConnectionCoverage.EvaluateInbound("tcp", 7999, "8.8.8.8", compiled, InboundDefault.AsIs, []));
        Assert.Equal(
            CoverageMark.Covered,
            ConnectionCoverage.EvaluateInbound("icmp", 0, "8.8.8.8", compiled, InboundDefault.AsIs, []));
        Assert.Equal(
            CoverageMark.Covered,
            ConnectionCoverage.EvaluateInbound("udp", 53, "8.8.8.8", compiled, InboundDefault.AsIs, []));
    }

    [Fact]
    public async Task Now_from_frozen_not_live_cfg_when_applied_equals_desired()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(
            SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);

        var host = NewHost("r2-now-" + Guid.NewGuid().ToString("N")[..6], "10.0.0.41");
        host.Mode = HostMode.Enforce;
        host.ModeInherited = false;
        host.InboundDefault = InboundDefault.AsIs;
        host.InboundDefaultInherited = false;
        host.DesiredVersion = 1;
        host.AppliedVersion = 1;
        db.Hosts.Add(host);
        db.HostStates.Add(State(host.Id, "10.0.0.41"));

        // Замороженный набор: AsIs (нет inbound-default).
        var frozenRules = new List<CompiledFirewallRule>
        {
            new()
            {
                Kind = "management",
                Priority = -32000,
                Direction = "In",
                Action = "Allow",
                Protocol = "Tcp",
                Port = "22",
                RemoteAddress = "10.0.0.5",
                Family = "ipv4",
            },
        };
        db.HostDesiredStates.Add(new HostDesiredState
        {
            HostId = host.Id,
            Version = 1,
            Hash = "frozen1",
            RulesJson = JsonSerializer.Serialize(frozenRules),
            ConfirmWindowSeconds = 60,
            CreatedAtUtc = DateTimeOffset.UtcNow,
        });

        // Живой cfg: запрет из своей подсети — без выкатки.
        host.InboundDefault = InboundDefault.DenyOwnSubnet;
        db.NetConnections.Add(Conn(host.Id, "Inbound", "TCP", 80, "10.0.0.99", 7));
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

        var edge = Assert.Single(graph.Edges, e => e.Direction == "in");
        var port = Assert.Single(edge.Ports);
        Assert.Equal(MapLinkState.AsIs, port.StateNow);
        Assert.Equal(MapLinkState.Denied, port.StateWill);
        Assert.True(port.Closing);
        Assert.True(edge.Closing);
    }

    [Fact]
    public async Task Monitor_only_will_equals_now_no_closing()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(
            SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);

        var host = NewHost("r2-mon-" + Guid.NewGuid().ToString("N")[..6], "10.0.0.42");
        host.Mode = HostMode.MonitorOnly;
        host.ModeInherited = false;
        host.InboundDefault = InboundDefault.DenyOwnSubnet;
        host.InboundDefaultInherited = false;
        db.Hosts.Add(host);
        db.HostStates.Add(State(host.Id, "10.0.0.42"));
        db.NetConnections.Add(Conn(host.Id, "Inbound", "TCP", 443, "10.0.0.88", 4));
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

        var edge = Assert.Single(graph.Edges);
        Assert.False(edge.Closing);
        Assert.All(edge.Ports, p =>
        {
            Assert.Equal(p.StateNow, p.StateWill);
            Assert.False(p.Closing);
        });
        var node = Assert.Single(graph.Nodes, n => n.Kind == "host");
        Assert.True(node.MonitorOnly);
    }

    [Fact]
    public async Task Autocollapse_by_threshold_without_explicit_flag()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(
            SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);
        // Минимум настройки = 10; автосвёртка при Count > threshold.
        await settings.SetAsync(SettingRegistry.MapCollapseThresholdKey, "10", "admin", UserRole.Admin);
        try
        {
            var group = new HostGroup
            {
                Id = Guid.NewGuid(),
                Name = "r2-ac-" + Guid.NewGuid().ToString("N")[..4],
                Order = 20,
                CreatedAtUtc = DateTimeOffset.UtcNow,
            };
            db.HostGroups.Add(group);
            for (var i = 0; i < 11; i++)
            {
                var h = NewHost($"r2-ac{i}-" + Guid.NewGuid().ToString("N")[..4], $"10.0.3.{10 + i}");
                db.Hosts.Add(h);
                db.HostStates.Add(State(h.Id, $"10.0.3.{10 + i}"));
                db.HostGroupMembers.Add(new HostGroupMember { HostGroupId = group.Id, HostId = h.Id });
                db.NetConnections.Add(Conn(h.Id, "Inbound", "TCP", 80, $"10.4.{i}.9", 3));
            }

            await db.SaveChangesAsync();

            var graph = await map.BuildAsync(
                new ConnectionMapQuery
                {
                    Period = SummaryPeriod.Hours24,
                    CollapseGroups = null,
                    GroupId = group.Id,
                },
                "admin",
                UserRole.Admin);
            Assert.True(graph.CollapseApplied);
            Assert.Contains(graph.Nodes, n => n.Kind == "group");
        }
        finally
        {
            await settings.SetAsync(
                SettingRegistry.MapCollapseThresholdKey,
                SettingRegistry.MapCollapseThresholdDefault.ToString(),
                "admin",
                UserRole.Admin);
        }
    }

    [Fact]
    public async Task Max_edges_reset_in_finally()
    {
        using var scope = _factory.Services.CreateScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.MapMaxEdgesKey, "1", "admin", UserRole.Admin);
        try
        {
            Assert.Equal(1, await settings.GetIntAsync(SettingRegistry.MapMaxEdgesKey));
        }
        finally
        {
            await settings.SetAsync(
                SettingRegistry.MapMaxEdgesKey,
                SettingRegistry.MapMaxEdgesDefault.ToString(),
                "admin",
                UserRole.Admin);
        }

        Assert.Equal(
            SettingRegistry.MapMaxEdgesDefault,
            await settings.GetIntAsync(SettingRegistry.MapMaxEdgesKey));
    }

    [Fact]
    public async Task Graph_200_hosts_sql_not_linear_and_timed()
    {
        var counter = new CountingInterceptor();
        await using var factory = new CountingMapFactory(counter);
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(
            SettingRegistry.ApplyManagementAddressesKey, "10.0.0.5", "admin", UserRole.Admin);

        const int n = 200;
        for (var i = 0; i < n; i++)
        {
            var ip = $"10.20.{i / 250}.{i % 250}";
            var h = NewHost($"r2-n{i}-" + Guid.NewGuid().ToString("N")[..3], ip);
            db.Hosts.Add(h);
            db.HostStates.Add(State(h.Id, ip));
            db.NetConnections.Add(Conn(h.Id, "Inbound", "TCP", 80, $"10.30.{i / 250}.{i % 250}", 1));
        }

        await db.SaveChangesAsync();

        // Прогрев (миграции/настройки уже были).
        counter.Reset();
        var sw = Stopwatch.StartNew();
        _ = await map.BuildAsync(
            new ConnectionMapQuery { Period = SummaryPeriod.Hours24, CollapseGroups = true },
            "admin",
            UserRole.Admin);
        sw.Stop();
        WarmMs200 = sw.ElapsedMilliseconds;

        counter.Reset();
        sw.Restart();
        var graph = await map.BuildAsync(
            new ConnectionMapQuery { Period = SummaryPeriod.Hours24, CollapseGroups = true },
            "admin",
            UserRole.Admin);
        sw.Stop();
        BuildMs200 = sw.ElapsedMilliseconds;
        SqlCommandCount = counter.Count;

        Assert.True(graph.Edges.Count > 0, "ожидались рёбра для 200 хостов");
        // Без батча было бы ~200*5+; с батчем — фиксированный порядок десятков.
        Assert.True(
            SqlCommandCount < 80,
            $"SQL-запросов на граф 200 хостов={SqlCommandCount}, ожидалось <80 (не линейно)");
        Assert.True(
            BuildMs200 < 60_000,
            $"Build 200 хостов занял {BuildMs200} мс (sql={SqlCommandCount};warmMs={WarmMs200})");
        // Метрики — в сообщении assert / статические поля; файл в %TEMP% не пишем.
    }

    [Fact]
    public void Broadcast_only_limited_and_known_own_subnet()
    {
        Assert.True(ConnectionMapEndpoint.IsServiceAddress(IPAddress.Parse("255.255.255.255")));
        Assert.True(ConnectionMapEndpoint.TryGetIpv4DirectedBroadcast("192.168.1.10/24", out var bc));
        Assert.Equal("192.168.1.255", bc.ToString());

        var empty = new Dictionary<string, IReadOnlyList<Guid>>(StringComparer.OrdinalIgnoreCase);
        // Любой x.x.x.255 без известной подсети — не служебный (приватный /24).
        var cls = ConnectionMapEndpoint.ClassifyRemote("10.1.2.255", empty, out _, out _);
        Assert.Equal(RemoteClass.Private, cls);

        var known = ConnectionMapEndpoint.CollectKnownBroadcasts(["192.168.1.0/24"]);
        Assert.Contains("192.168.1.255", known);
        cls = ConnectionMapEndpoint.ClassifyRemote(
            "192.168.1.255", empty, out _, out _, known);
        Assert.Equal(RemoteClass.Service, cls);

        var id = ConnectionMapEndpoint.ResolveRemoteNodeId(
            "10.50.50.255", empty, null, out _, out var kind, out _);
        Assert.Equal("net:10.50.50.255", id);
        Assert.Equal("subnet", kind);
    }

    private sealed class CountingMapFactory(CountingInterceptor interceptor) : MkFwWebApplicationFactory
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            base.ConfigureWebHost(builder);
            builder.ConfigureTestServices(services =>
            {
                // Удаляем прежнюю регистрацию DbContext и ставим с interceptor.
                services.RemoveAll<MkFwDbContext>();
                services.RemoveAll<DbContextOptions<MkFwDbContext>>();
                services.AddSingleton(interceptor);
                services.AddDbContext<MkFwDbContext>((sp, options) =>
                {
                    var cfg = sp.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>();
                    var dataDir = cfg["MkFw:DataDir"]
                                  ?? throw new InvalidOperationException("MkFw:DataDir");
                    var dbPath = Path.Combine(dataDir, "mkfw.db");
                    options.UseSqlite($"Data Source={dbPath};Cache=Shared")
                        .AddInterceptors(sp.GetRequiredService<CountingInterceptor>());
                });
            });
        }
    }

    /// <summary>Сырые числа последнего Graph_200_* для отчёта.</summary>
    public static int SqlCommandCount { get; private set; }

    public static long BuildMs200 { get; private set; }

    public static long WarmMs200 { get; private set; }

    private static Host NewHost(string name, string ip) => new()
    {
        Id = Guid.NewGuid(),
        Hostname = name,
        MachineId = Guid.NewGuid().ToString("N"),
        OsFamily = OsFamily.Linux,
        OsName = "Linux",
        OsVersion = "1",
        IpAddresses = $"[\"{ip}\"]",
        AgentVersion = "0.10.1",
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

    private sealed class CountingInterceptor : DbCommandInterceptor
    {
        public int Count { get; private set; }

        public void Reset() => Count = 0;

        public override InterceptionResult<DbDataReader> ReaderExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result)
        {
            Count++;
            return base.ReaderExecuting(command, eventData, result);
        }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            Count++;
            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }
    }
}
