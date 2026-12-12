namespace MkFw.Contracts.Agent;

public sealed class PollResponse
{
    public required int PollIntervalSeconds { get; init; }

    public required int JitterPercent { get; init; }

    public required bool RenewCertificate { get; init; }

    public required string Mode { get; init; }
}
