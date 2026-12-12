namespace MkFw.Agent.Apply;

/// <summary>Абстракция firewall-cmd: чтение + одноразовая уборка наследия rich rules (без --reload).</summary>
public interface IFirewallCmd
{
    (int ExitCode, string Stdout, string Stderr) Run(IReadOnlyList<string> args, TimeSpan timeout);
}

public sealed class ProcessFirewallCmd : IFirewallCmd
{
    public (int ExitCode, string Stdout, string Stderr) Run(IReadOnlyList<string> args, TimeSpan timeout)
    {
        if (!Monitoring.AllowedAgentCommands.IsAllowed("firewall-cmd", args))
        {
            throw new InvalidOperationException(
                "Команда firewall-cmd вне белого списка: " + string.Join(' ', args));
        }

        return Monitoring.ProcessRunner.Run("firewall-cmd", args, timeout);
    }
}
