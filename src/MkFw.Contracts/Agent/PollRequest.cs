namespace MkFw.Contracts.Agent;

public sealed class PollRequest
{
    public required string AgentVersion { get; init; }

    public required string Hostname { get; init; }

    public required string OsVersion { get; init; }

    /// <summary>Имя ОС (PRETTY_NAME / ProductName). Необязательно: старые агенты не шлют.</summary>
    public string? OsName { get; init; }

    public required string[] IpAddresses { get; init; }

    /// <summary>SHA-256 hex последнего отправленного снимка правил; пусто — ещё не слали.</summary>
    public string? RulesHash { get; init; }

    /// <summary>SHA-256 hex последнего отправленного снимка портов.</summary>
    public string? PortsHash { get; init; }

    /// <summary>Формат установленного пакета: msi | rpm | deb. Старые агенты не шлют.</summary>
    public string? PackageFormat { get; init; }
}

