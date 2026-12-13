using MkFw.Contracts.Apply;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

/// <summary>Подписи узлов подсети на карте (как в map-demo-5d.html + объект панели).</summary>
public static class ConnectionMapSubnetLabels
{
    public static string ForSubnet(string display, int memberCount, IReadOnlyList<NetObject>? addressObjects)
    {
        if (string.IsNullOrWhiteSpace(display))
        {
            return "сеть";
        }

        var isCidr = display.Contains('/', StringComparison.Ordinal);
        if (!isCidr && memberCount <= 1)
        {
            return display;
        }

        var objectName = FindMatchingObjectName(display, addressObjects);
        var second = memberCount > 1 ? $"{display} · {memberCount} адр." : display;
        if (objectName is not null)
        {
            return $"{objectName}\n{second}";
        }

        // Без объекта: адрес уже в первой строке — второй только число адресов (без повтора CIDR).
        return memberCount > 1 ? $"{display}\n{memberCount} адр." : display;
    }

    internal static string? FindMatchingObjectName(string display, IReadOnlyList<NetObject>? objects)
    {
        if (objects is not { Count: > 0 })
        {
            return null;
        }

        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (CidrList.TryNormalize(display, out var norm, out _))
        {
            targets.Add(norm);
        }

        targets.Add(display);

        foreach (var obj in objects)
        {
            if (obj.Kind != NetObjectKind.Addresses || string.IsNullOrWhiteSpace(obj.Value))
            {
                continue;
            }

            if (!CidrList.TryParse(obj.Value, out var cidrs, out _))
            {
                continue;
            }

            foreach (var c in cidrs)
            {
                if (targets.Contains(c))
                {
                    return obj.Name;
                }
            }
        }

        return null;
    }

    public static IReadOnlySet<string> BroadcastsForHost(ConnectionMapHostContext ctx) =>
        ConnectionMapEndpoint.CollectKnownBroadcasts(ctx.OwnSubnetsNow.Concat(ctx.OwnSubnetsWill));
}