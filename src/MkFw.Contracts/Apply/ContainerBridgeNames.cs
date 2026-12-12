namespace MkFw.Contracts.Apply;

/// <summary>Имена интерфейсов мостов/контейнеров — не управляем и не берём в «свою подсеть».</summary>
public static class ContainerBridgeNames
{
    private static readonly string[] Prefixes =
    [
        "docker",
        "br-",
        "podman",
        "cni",
        "veth",
        "virbr",
    ];

    public static bool IsContainerBridge(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var n = name.Trim();
        foreach (var p in Prefixes)
        {
            if (n.StartsWith(p, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
