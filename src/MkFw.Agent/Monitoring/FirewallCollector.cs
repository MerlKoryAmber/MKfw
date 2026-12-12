using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

public static class FirewallCollector
{
    public static FirewallSnapshot Collect(ILogger? logger = null)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return WindowsFirewallReader.Collect(logger);
            }

            return LinuxFirewallCollector.Collect(logger);
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Сбор правил файрвола не удался");
            return new FirewallSnapshot("error", new FirewallPayload
            {
                RawText = ex.Message,
                Rules = [],
            });
        }
    }
}
