using System.Net;
using MkFw.Agent;
using MkFw.Agent.Apply;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Monitoring;

namespace MkFw.Tests;

/// <summary>Windows: набор ставится в WFP сверху вниз (ADR-0008).</summary>
public class Stage4WindowsApplyTests
{
    private const string Server = "10.0.0.10";

    /// <summary>В файрволе Windows это открывало 22 всем: запрет вырезал порт для любых адресов.</summary>
    [Fact]
    public void Разрешение_одному_адресу_не_открывает_порт_остальным()
    {
        var set = Filters(InboundDefaultKind.DenyEverywhere,
            Rule(RuleAction.Allow, "22", "10.0.0.7"), Rule(RuleAction.Allow, "22", "192.0.2.4"));

        Assert.True(Passes(set, WfpRuleSet.Tcp, 22, "10.0.0.7"));
        Assert.True(Passes(set, WfpRuleSet.Tcp, 22, "192.0.2.4"));
        Assert.False(Passes(set, WfpRuleSet.Tcp, 22, "10.0.0.8"));
        Assert.False(Passes(set, WfpRuleSet.Tcp, 22, "198.51.100.1"));
        Assert.False(Passes(set, WfpRuleSet.Tcp, 22, "2001:db8::1"));
        Assert.False(Passes(set, WfpRuleSet.Tcp, 445, "10.0.0.7"));
    }

    [Fact]
    public void Действует_верхнее_правило()
    {
        var allowFirst = Filters(InboundDefaultKind.AsIs,
            Rule(RuleAction.Allow, "443", "10.0.0.7"), Rule(RuleAction.Deny, "443", "10.0.0.0/24"));
        Assert.True(Passes(allowFirst, WfpRuleSet.Tcp, 443, "10.0.0.7"));
        Assert.False(Passes(allowFirst, WfpRuleSet.Tcp, 443, "10.0.0.8"));
        Assert.True(Passes(allowFirst, WfpRuleSet.Tcp, 443, "10.0.1.8"));

        var denyFirst = Filters(InboundDefaultKind.AsIs,
            Rule(RuleAction.Deny, "443", "10.0.0.0/24"), Rule(RuleAction.Allow, "443", "10.0.0.7"));
        Assert.False(Passes(denyFirst, WfpRuleSet.Tcp, 443, "10.0.0.7"));
    }

    [Fact]
    public void Запрет_своей_подсети_не_трогает_другие()
    {
        var set = Filters(InboundDefaultKind.DenyOwnSubnet, Rule(RuleAction.Allow, "8000-8100", "10.0.0.0/24"));
        Assert.True(Passes(set, WfpRuleSet.Tcp, 8050, "10.0.0.8"));
        Assert.False(Passes(set, WfpRuleSet.Tcp, 8101, "10.0.0.8"));
        Assert.False(Passes(set, WfpRuleSet.Udp, 8050, "10.0.0.8"));
        Assert.True(Passes(set, WfpRuleSet.Tcp, 445, "172.16.5.5"));
    }

    /// <summary>Вшитая защита: сервер управления проходит при любом наборе, даже если его запретили явно.</summary>
    [Fact]
    public void Сервер_управления_доступен_всегда()
    {
        var set = Filters(InboundDefaultKind.DenyEverywhere,
            Rule(RuleAction.Deny, "8444", Server), Rule(RuleAction.Deny, "1-65535", null));
        Assert.StartsWith("MKFW 001 Сервер управления", set[0].Name, StringComparison.Ordinal);
        Assert.Equal(Server, set[0].Remote);
        foreach (var port in new[] { 1, 22, 8444, 65535 })
        {
            Assert.True(Passes(set, WfpRuleSet.Tcp, port, Server));
            Assert.True(Passes(set, WfpRuleSet.Udp, port, Server));
        }
    }

    [Fact]
    public void Запрет_отовсюду_не_отрезает_хост_от_сети()
    {
        var set = Filters(InboundDefaultKind.DenyEverywhere);
        Assert.True(Passes(set, WfpRuleSet.Tcp, 5432, "127.0.0.1", loopback: true));
        Assert.True(Passes(set, WfpRuleSet.Tcp, 5432, "::1", loopback: true));
        Assert.True(Passes(set, WfpRuleSet.Udp, 68, "10.0.0.1", remotePort: 67));
        Assert.True(Passes(set, WfpRuleSet.Udp, 546, "fe80::1", remotePort: 547));
        Assert.True(Passes(set, WfpRuleSet.IcmpV6, 135, "fe80::1"));
        Assert.True(Passes(set, WfpRuleSet.IcmpV6, 134, "fe80::1"));

        Assert.False(Passes(set, WfpRuleSet.Udp, 68, "10.0.0.1", remotePort: 5000));
        Assert.True(Passes(set, WfpRuleSet.Igmp, 0, "10.0.0.1"));
        Assert.False(Passes(set, WfpRuleSet.Icmp, 8, "10.0.0.1"));
        Assert.False(Passes(set, WfpRuleSet.IcmpV6, 128, "fe80::1"));
    }

    [Fact]
    public void Набор_без_сервера_и_непонятное_правило_отклоняются()
    {
        Assert.Throws<InvalidOperationException>(() => WfpRuleSet.Build([]));
        Assert.Throws<InvalidOperationException>(() => WfpRuleSet.Build(Compile(InboundDefaultKind.DenyEverywhere)));

        CompiledFirewallRule Odd(string kind, int priority, string action, string proto) => new()
        {
            Kind = kind, Priority = priority, Direction = "In", Action = action, Protocol = proto, Family = "ipv4",
        };
        var server = Odd("server", ApplyConstants.PriorityServer, "Allow", "Any");
        Assert.Throws<InvalidOperationException>(() => WfpRuleSet.Build([server, Odd("host", -5, "Block", "Tcp")]));
        Assert.Throws<InvalidOperationException>(() => WfpRuleSet.Build([server, Odd("host", -5, "Deny", "Sctp")]));
    }

    [Fact]
    public void Ключ_фильтра_меняется_с_местом_и_содержимым()
    {
        var a = new WfpFilterSpec { Name = "x", Allow = true, Protocol = 6, PortFrom = 22, PortTo = 22 };
        var b = new WfpFilterSpec { Name = "x", Allow = false, Protocol = 6, PortFrom = 22, PortTo = 22 };
        Assert.Equal(a.Key(1), AgentJson.DeserializeApi<WfpFilterSpec>(AgentJson.SerializeApi(a))!.Key(1));
        Assert.NotEqual(a.Key(1), a.Key(2));
        Assert.NotEqual(a.Key(1), b.Key(1));
    }

    [Fact]
    public async Task Применение_ставит_набор_и_выключает_файрвол_Windows()
    {
        using var t = new Rig();
        var outcome = await t.ApplyAsync(1, confirm: true);
        Assert.Equal(nameof(ApplyResultStatus.Applied), outcome.Status);
        Assert.NotEmpty(t.Filter.Installed);
        Assert.Equal(1, t.Policy.OffCalls);
        Assert.Equal(1, t.LegacyRemoved);
        Assert.Equal(t.Filter.Installed.Count, t.Store.Load().WindowsFilters.Count);
    }

    [Fact]
    public async Task Нет_подтверждения_возвращается_прежний_набор()
    {
        using var t = new Rig();
        Assert.Equal(nameof(ApplyResultStatus.RolledBack), (await t.ApplyAsync(1, confirm: false)).Status);
        Assert.Empty(t.Filter.Installed);

        await t.ApplyAsync(1, confirm: true);
        var first = t.Filter.Installed.Keys.ToHashSet();
        Assert.Equal(nameof(ApplyResultStatus.RolledBack), (await t.ApplyAsync(2, confirm: false, port: "443")).Status);
        Assert.Equal(first, t.Filter.Installed.Keys.ToHashSet());
        Assert.Equal(1, t.Store.Load().Version);
        Assert.Null(t.Store.LoadTransaction());
    }

    [Fact]
    public async Task Служба_BFE_не_работает_это_отказ_а_не_Применено()
    {
        using var t = new Rig();
        t.Filter.Broken = true;
        var outcome = await t.ApplyAsync(1, confirm: true);
        Assert.Equal(nameof(ApplyResultStatus.Rejected), outcome.Status);
        Assert.Contains("BFE", outcome.ErrorRu, StringComparison.Ordinal);
        Assert.Equal(0, t.Store.Load().Version);
    }

    /// <summary>Запись «прошла», но в системе набора нет — это не «Применено».</summary>
    [Fact]
    public async Task Набор_не_встал_это_отказ()
    {
        using var t = new Rig();
        t.Filter.LosesOne = true;
        var outcome = await t.ApplyAsync(1, confirm: true);
        Assert.Equal(nameof(ApplyResultStatus.Rejected), outcome.Status);
        Assert.Equal(0, t.Store.Load().Version);
    }

    [Fact]
    public async Task Сбой_политики_файрвола_не_отменяет_подтверждённый_набор()
    {
        using var t = new Rig();
        t.Policy.Fails = true;
        Assert.Equal(nameof(ApplyResultStatus.Applied), (await t.ApplyAsync(1, confirm: true)).Status);
        Assert.NotEmpty(t.Filter.Installed);
    }

    [Fact]
    public async Task Сверка_видит_снятое_и_лишнее_а_возврат_ставит_набор_целиком()
    {
        using var t = new Rig();
        Assert.Equal(DriftStates.NoSet, t.Applier.Check()!.State);
        await t.ApplyAsync(1, confirm: true);
        Assert.Equal(DriftStates.Ok, t.Applier.Check()!.State);
        var first = t.Filter.Installed.Keys.ToHashSet();
        t.Filter.Installed.Remove(first.First());
        t.Filter.Installed[Guid.NewGuid()] = new WfpFilterSpec { Name = "чужое", Allow = true };

        var drift = t.Applier.Check()!;
        Assert.Equal((DriftStates.Drift, 1, 1), (drift.State, drift.Missing.Count, drift.Extra.Count));
        Assert.Equal(first.Count, t.Filter.Installed.Count); // сверка ничего не меняет

        // набор без текущего адреса сервера управления не ставится
        var refused = t.Applier.RestoreConfirmed(Endpoint("10.0.0.99"))!;
        Assert.Equal(nameof(ApplyResultStatus.Rejected), refused.Status);
        Assert.Equal(DriftStates.Drift, t.Applier.Check()!.State);

        Assert.Equal(nameof(ApplyResultStatus.Applied), t.Applier.RestoreConfirmed(Endpoint(Server))!.Status);
        Assert.Equal(first, t.Filter.Installed.Keys.ToHashSet());

        t.Filter.Broken = true;
        Assert.Contains("BFE", t.Applier.Check()!.Error, StringComparison.Ordinal);
    }

    private static ServerAccessGuard.ServerEndpoint Endpoint(string ip) => new([IPAddress.Parse(ip)], 8444, false);

    [Fact]
    public async Task Перезапуск_до_подтверждения_откатывает_и_повторяет_при_сбое()
    {
        using var t = new Rig();
        await t.ApplyAsync(1, confirm: true);
        var first = t.Store.Load();
        var pending = AppliedRulesStore.FromWindows(2, "h2", Filters(InboundDefaultKind.DenyEverywhere));
        t.Filter.Replace(pending.WindowsFilters);
        t.Store.SaveTransaction(new AppliedRulesStore.Transaction { Version = 2, Hash = "h2", Previous = first, Pending = pending });

        t.Filter.Broken = true;
        Assert.Equal(nameof(ApplyResultStatus.Rejected), t.Applier.RecoverIncompleteTransaction()!.Status);
        Assert.NotNull(t.Store.LoadTransaction());

        t.Filter.Broken = false;
        Assert.Equal(nameof(ApplyResultStatus.RolledBack), t.Applier.RecoverIncompleteTransaction()!.Status);
        Assert.Null(t.Store.LoadTransaction());
        Assert.Equal(first.WindowsFilters.Select((f, i) => f.Key(i)).ToHashSet(), t.Filter.Installed.Keys.ToHashSet());
    }

    [Fact]
    public async Task Только_наблюдение_снимает_всё_своё()
    {
        using var t = new Rig();
        await t.ApplyAsync(1, confirm: true);
        Assert.Equal(nameof(ApplyResultStatus.Cleared), t.Applier.ClearAll().Status);
        Assert.Empty(t.Filter.Installed);
        Assert.Equal(AppliedRulesStore.LoadStatus.Missing, t.Store.TryLoad().Status);
    }

    /// <summary>Снятие не удалось — повторится; снято — сверка не вернёт фильтры, даже если старые правила не убрались.</summary>
    [Fact]
    public async Task Неудачное_снятие_повторяется_а_снятое_не_возвращается()
    {
        using var t = new Rig();
        await t.ApplyAsync(1, confirm: true);
        t.Filter.Broken = true;
        Assert.Equal(nameof(ApplyResultStatus.Rejected), t.Applier.ClearAll().Status);
        Assert.Equal(1, t.Store.Load().Version);

        t.Filter.Broken = false;
        t.LegacyFails = true;
        Assert.Equal(nameof(ApplyResultStatus.Cleared), t.Applier.ClearAll().Status);
        t.Applier.RestoreAtStartup();
        Assert.Empty(t.Filter.Installed);
    }

    [Fact]
    public void Набор_старого_вида_снимается_и_панель_об_этом_узнаёт()
    {
        using var t = new Rig();
        t.Store.Save(new AppliedRulesStore.Snapshot { Version = 5, Hash = "old", WindowsRulesJson = "[]" });
        var outcome = t.Applier.RecoverIncompleteTransaction()!;
        Assert.Equal(nameof(ApplyResultStatus.Rejected), outcome.Status);
        Assert.Equal(5, outcome.Version);
        Assert.Contains("Применить", outcome.ErrorRu, StringComparison.Ordinal);
        Assert.Equal(1, t.LegacyRemoved);
        Assert.Null(t.Applier.RecoverIncompleteTransaction());
    }

    [Fact]
    public void Удаление_агента_сбой_шага_не_останавливает_остальные()
    {
        var done = new List<string>();
        using var log = new StringWriter();
        var code = CleanupCommand.RunSteps(
            log,
            ("первый", () => throw new InvalidOperationException("нет")),
            ("второй", () => done.Add("2")));
        Assert.Equal(1, code);
        Assert.Equal(["2"], done);
        Assert.Contains("FAIL первый: нет", log.ToString(), StringComparison.Ordinal);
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

    private static HostRuleDraft Rule(RuleAction action, string ports, string? remote) => new()
    {
        Direction = RuleDirection.In, Action = action, Protocol = RuleProtocol.Tcp, Ports = ports, RemoteAddresses = remote,
    };

    private static IReadOnlyList<CompiledFirewallRule> Compile(InboundDefaultKind inbound, params HostRuleDraft[] rules)
    {
        var compiled = DesiredStateCompiler.Compile(new CompileInput
        {
            InboundDefault = inbound,
            HostRules = rules.Select((r, i) => new HostRuleDraft
            {
                Order = i, Direction = r.Direction, Action = r.Action, Protocol = r.Protocol, Ports = r.Ports,
                RemoteAddresses = r.RemoteAddresses,
            }).ToList(),
            ManagementAddresses = ["10.0.0.5/32"],
            ManagementPorts = ["3389"],
            OwnSubnets = ["10.0.0.0/24"],
        });
        Assert.True(compiled.Ok, compiled.ErrorRu);
        return compiled.Rules;
    }

    private static List<WfpFilterSpec> Filters(InboundDefaultKind inbound, params HostRuleDraft[] rules)
    {
        var guard = ServerAccessGuard.EnsureServerAccess(
            Compile(inbound, rules), new ServerAccessGuard.ServerEndpoint([IPAddress.Parse(Server)], 8444, false));
        Assert.True(guard.Ok, guard.ErrorRu);
        return WfpRuleSet.Build(guard.AugmentedRules);
    }

    /// <summary>То же, что делает WFP: первый подошедший фильтр, иначе пропустить.</summary>
    private static bool Passes(
        IReadOnlyList<WfpFilterSpec> set, int proto, int port, string remote, int remotePort = 50000, bool loopback = false)
    {
        var ip = IPAddress.Parse(remote);
        var v6 = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        foreach (var f in set)
        {
            if (f.V6 == v6
                && (!f.Loopback || loopback)
                && (f.Protocol is null || f.Protocol == proto)
                && (f.PortFrom is null || (port >= f.PortFrom && port <= f.PortTo))
                && (f.RemotePort is null || f.RemotePort == remotePort)
                && (f.Remote is null || (f.Remote.Contains('/') ? IPNetwork.Parse(f.Remote).Contains(ip) : IPAddress.Parse(f.Remote).Equals(ip))))
            {
                return f.Allow;
            }
        }

        return true;
    }

    private sealed class Rig : IDisposable
    {
        private readonly string _dir = Directory.CreateTempSubdirectory("mkfw-wfp-").FullName;

        public Rig()
        {
            Store = new AppliedRulesStore(_dir);
            Applier = new WindowsApplier(Filter, Policy, Store, () =>
            {
                if (LegacyFails) throw new InvalidOperationException("служба файрвола не работает");
                LegacyRemoved++;
            });
        }

        public FakeFilter Filter { get; } = new();
        public FakePolicy Policy { get; } = new();
        public AppliedRulesStore Store { get; }
        public WindowsApplier Applier { get; }
        public int LegacyRemoved { get; private set; }
        public bool LegacyFails { get; set; }

        public Task<ApplyOutcome> ApplyAsync(long version, bool confirm, string port = "22") =>
            Applier.ApplyAsync(
                new DesiredStateDto
                {
                    Version = version, Hash = "h" + version, ConfirmWindowSeconds = 30,
                    Rules = Compile(InboundDefaultKind.DenyOwnSubnet, Rule(RuleAction.Allow, port, "10.0.0.0/24")),
                },
                "Enforce", $"https://{Server}:8444/", _dir,
                () => new HttpClient(new ConfirmHandler(confirm)) { BaseAddress = new Uri($"https://{Server}:8444/") });

        public void Dispose()
        {
            try { Directory.Delete(_dir, true); } catch (IOException) { /* временный каталог */ }
        }
    }

    private sealed class ConfirmHandler(bool ok) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(ok ? HttpStatusCode.OK : HttpStatusCode.RequestTimeout));
    }

    private sealed class FakePolicy : IWindowsFirewallPolicy
    {
        public int OffCalls { get; private set; }
        public bool Fails { get; set; }

        public void TurnOff()
        {
            OffCalls++;
            if (Fails) throw new InvalidOperationException("нет доступа к политике");
        }

        public void Restore() { }
    }

    internal sealed class FakeFilter : IPacketFilter
    {
        public Dictionary<Guid, WfpFilterSpec> Installed { get; private set; } = [];
        public bool Broken { get; set; }
        public bool LosesOne { get; set; }

        public IReadOnlyDictionary<Guid, WfpFilterSpec> List()
        {
            Check();
            return Installed;
        }

        public void Replace(IReadOnlyList<WfpFilterSpec> filters)
        {
            Check();
            Installed = filters.Select((f, i) => (f, i)).Skip(LosesOne ? 1 : 0).ToDictionary(x => x.f.Key(x.i), x => x.f);
        }

        public void Clear()
        {
            Check();
            Installed = [];
        }

        private void Check()
        {
            if (Broken) throw new WfpException(0x6D9, "служба BFE не работает");
        }
    }
}
