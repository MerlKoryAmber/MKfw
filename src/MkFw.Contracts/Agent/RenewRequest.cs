namespace MkFw.Contracts.Agent;

public sealed class RenewRequest
{
    public required string CsrPem { get; init; }
}
