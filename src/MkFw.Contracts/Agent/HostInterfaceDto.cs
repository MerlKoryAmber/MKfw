namespace MkFw.Contracts.Agent;

/// <summary>Адрес интерфейса хоста (для «своей подсети»).</summary>
public sealed class HostInterfaceDto
{
    public required string Name { get; init; }

    public required string Address { get; init; }

    public int PrefixLength { get; init; }
}
