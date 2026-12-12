namespace MkFw.Contracts.Agent;

public sealed class EnrollRequest
{
    public required string Token { get; init; }

    public required string MachineId { get; init; }

    public required string Hostname { get; init; }

    public required string OsFamily { get; init; }

    public required string OsName { get; init; }

    public required string OsVersion { get; init; }

    public required string AgentVersion { get; init; }

    public required string[] IpAddresses { get; init; }

    public required string CsrPem { get; init; }
}
