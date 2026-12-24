namespace MkFw.Contracts.Agent;

/// <summary>Полезная нагрузка хэша снимка правил. Имена JSON — camelCase, как у прежнего анонимного типа.</summary>
public sealed class RulesHashInput
{
    public required IReadOnlyList<FirewallRuleDto> Rules { get; init; }

    public string? RawText { get; init; }

    public string? DetailJson { get; init; }
}

/// <summary>Полезная нагрузка хэша портов + интерфейсов + пробросов контейнеров.</summary>
public sealed class PortsInterfacesHashInput
{
    public required IReadOnlyList<ListeningPortDto> Ports { get; init; }

    public required IReadOnlyList<HostInterfaceDto> Interfaces { get; init; }

    public required IReadOnlyList<ContainerPortMapDto> ContainerPorts { get; init; }
}
