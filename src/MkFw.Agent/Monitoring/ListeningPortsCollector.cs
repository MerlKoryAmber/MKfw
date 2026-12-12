using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

public static class ListeningPortsCollector
{
    public static IReadOnlyList<ListeningPortDto> Collect(ILogger? logger = null)
    {
        try
        {
            return OperatingSystem.IsWindows()
                ? WindowsListeningPorts.Collect(logger)
                : LinuxListeningPorts.Collect(logger);
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Сбор слушающих портов не удался");
            return [];
        }
    }
}
