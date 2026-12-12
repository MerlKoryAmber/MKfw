namespace MkFw.Contracts.Apply;

/// <summary>Соответствие опубликованного порта хоста адресу:порту контейнера (DNAT).</summary>
public sealed class ContainerPortMap
{
    public required string Protocol { get; init; }

    public int HostPort { get; init; }

    public required string ContainerAddress { get; init; }

    public int ContainerPort { get; init; }

    public string Display => $"{HostPort} → {ContainerAddress}:{ContainerPort}";
}
