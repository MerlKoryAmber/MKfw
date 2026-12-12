using System.Runtime.Versioning;
using MkFw.Agent.Monitoring;

namespace MkFw.Tests;

public sealed class WindowsFirewallCollectSmokeTests
{
    [Fact]
    [SupportedOSPlatform("windows")]
    public void Windows_collect_rules_count_nonzero()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var snap = FirewallCollector.Collect();
        Assert.Equal("windows", snap.Backend);
        Assert.NotNull(snap.Firewall.Rules);
        // Сырое число для отчёта: Collect vs Get-NetFirewallRule (сверка руками / в REPORT).
        Assert.True(snap.Firewall.Rules!.Count > 0, $"rules={snap.Firewall.Rules.Count}");
        var ports = ListeningPortsCollector.Collect();
        Assert.True(ports.Count > 0, $"ports={ports.Count}");
        // Печать в вывод теста для REPORT
        Console.WriteLine($"WINDOWS_RULES_COLLECTED={snap.Firewall.Rules.Count}");
        Console.WriteLine($"WINDOWS_PORTS_COLLECTED={ports.Count}");
    }
}
