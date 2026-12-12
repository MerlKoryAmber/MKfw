namespace MkFw.Contracts.Agent;

public sealed class EnrollResponse
{
    public required Guid HostId { get; init; }

    public required string CertificatePem { get; init; }

    public required string CaPem { get; init; }

    public required int PollIntervalSeconds { get; init; }

    public required int JitterPercent { get; init; }
}
