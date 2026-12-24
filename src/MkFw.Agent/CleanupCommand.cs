using MkFw.Agent.Apply;
using MkFw.Agent.Configuration;

namespace MkFw.Agent;

/// <summary>
/// <c>mkfw-agent cleanup</c>: удаление агента с Windows — снять свои фильтры, вернуть файрвол Windows как был.
/// Шаги независимы: сбой одного не отменяет остальные.
/// </summary>
public static class CleanupCommand
{
    public static int Run()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("Команда cleanup — только для Windows.");
            return 1;
        }

        var dataDir = AgentPaths.ResolveDataDir(new AgentOptions());
        // сначала вернуть файрвол Windows, потом снять свои правила — чтобы хост не остался открытым
        return RunSteps(
            Console.Out,
            ("файрвол Windows", new WindowsFirewallPolicy(dataDir).Restore),
            ("фильтры MK FW", new WfpPacketFilter().Clear),
            ("правила старого вида", LegacyWindowsRules.Remove),
            ("хранилище набора", new AppliedRulesStore(dataDir).Clear));
    }

    public static int RunSteps(TextWriter log, params (string Name, Action Body)[] steps)
    {
        var failed = 0;
        foreach (var (name, body) in steps)
        {
            try
            {
                body();
                log.WriteLine("OK " + name);
            }
            catch (Exception ex)
            {
                failed++;
                log.WriteLine("FAIL " + name + ": " + ex.Message);
            }
        }

        return failed == 0 ? 0 : 1;
    }
}