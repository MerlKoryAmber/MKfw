namespace MkFw.Contracts.Agent;

public sealed class PollRequest
{
    public required string AgentVersion { get; init; }

    public required string Hostname { get; init; }

    public required string OsVersion { get; init; }

    /// <summary>Имя ОС (PRETTY_NAME / ProductName). Необязательно: старые агенты не шлют.</summary>
    public string? OsName { get; init; }

    public required string[] IpAddresses { get; init; }
}
