namespace MkFw.Contracts.Agent;

public sealed class RenewResponse
{
    public required string CertificatePem { get; init; }

    public required string CaPem { get; init; }
}
