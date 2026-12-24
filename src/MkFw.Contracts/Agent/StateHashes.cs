using System.Diagnostics.CodeAnalysis;
using MkFw.Contracts.Apply;

namespace MkFw.Contracts.Agent;

/// <summary>
/// Общий для агента и сервера хэш «порты + интерфейсы». Интерфейсы входят в хэш, иначе их смена
/// (или появление поля после обновления агента) не вызывает повторной отправки снимка —
/// и «своя подсеть» на сервере остаётся пустой (лаба 12.12.2026).
/// </summary>
public static class StateHashes
{
    public static IReadOnlyList<HostInterfaceDto> NormalizeInterfaces(IEnumerable<HostInterfaceDto>? interfaces) =>
        (interfaces ?? [])
            .Where(i => !string.IsNullOrWhiteSpace(i.Name) && !string.IsNullOrWhiteSpace(i.Address))
            .Where(i => !ContainerBridgeNames.IsContainerBridge(i.Name))
            .OrderBy(i => i.Name, StringComparer.Ordinal)
            .ThenBy(i => i.Address, StringComparer.Ordinal)
            .ToList();

    [RequiresUnreferencedCode(StableJsonHash.ReflectionJson)]
    public static IReadOnlyList<ListeningPortDto> SortPorts(IEnumerable<ListeningPortDto>? ports) =>
        (ports ?? [])
            .OrderBy(p => StableJsonHash.CanonicalJson(p), StringComparer.Ordinal)
            .ToList();

    [RequiresUnreferencedCode(StableJsonHash.ReflectionJson)]
    public static string PortsAndInterfaces(
        IEnumerable<ListeningPortDto>? ports,
        IEnumerable<HostInterfaceDto>? interfaces,
        IEnumerable<ContainerPortMapDto>? containerPorts = null) =>
        StableJsonHash.Sha256Hex(new
        {
            ports = SortPorts(ports),
            interfaces = NormalizeInterfaces(interfaces),
            // пробросы контейнеров тоже: иначе их смена не доходит до сервера (лаба 13.12)
            containerPorts = (containerPorts ?? [])
                .OrderBy(c => StableJsonHash.CanonicalJson(c), StringComparer.Ordinal)
                .ToList(),
        });
}
