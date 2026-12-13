using System.Net;
using System.Net.Sockets;
using MkFw.Contracts.Apply;

namespace MkFw.Server.Agents.Apply;

/// <summary>Разрешение удалённого адреса в узел карты: хост / подсеть / служебные / Интернет.</summary>
public static class ConnectionMapEndpoint
{
    public const string InternetId = "internet";
    public const string NoGroupId = "g:none";
    public const string ServiceId = "svc:special";
    public const string LinkLocalId = "svc:linklocal";
    public const string AmbiguousPrefix = "amb:";

    public static bool IsPublicUnicast(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || IsPrivateOrLocal(ip) || IsServiceAddress(ip))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b.Length == 4 && b[0] >= 224)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>RFC1918 / CGNAT / link-local / ULA — без опоры на IPAddress.IsPrivate.</summary>
    public static bool IsPrivateOrLocal(IPAddress ip)
    {
        ip = UnwrapMapped(ip);
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
        {
            if (b[0] == 10) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 127) return true;
            // CGNAT 100.64/10
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
        {
            if (ip.IsIPv6LinkLocal) return true;
            if ((b[0] & 0xfe) == 0xfc) return true;
            if (IPAddress.IsLoopback(ip)) return true;
            return false;
        }

        return false;
    }

    public static bool IsLinkLocal(IPAddress ip)
    {
        ip = UnwrapMapped(ip);
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b.Length == 4 && b[0] == 169 && b[1] == 254;
        }

        return ip.IsIPv6LinkLocal;
    }

    /// <summary>loopback / unspecified / multicast / limited broadcast (255.255.255.255).</summary>
    public static bool IsServiceAddress(IPAddress ip)
    {
        ip = UnwrapMapped(ip);
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b.Length != 4) return false;
            if (b[0] >= 224) return true; // multicast + reserved
            if (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) return true;
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return b.Length == 16 && (b[0] & 0xff) == 0xff; // ff00::/8
        }

        return false;
    }

    /// <summary>
    /// Направленный broadcast известной подсети хоста (из адресов/маски), не любой x.x.x.255.
    /// </summary>
    public static bool IsKnownSubnetBroadcast(IPAddress ip, IReadOnlySet<string>? knownBroadcasts)
    {
        if (knownBroadcasts is null || knownBroadcasts.Count == 0)
        {
            return false;
        }

        ip = UnwrapMapped(ip);
        return knownBroadcasts.Contains(ip.ToString());
    }

    /// <summary>Собрать IPv4 directed-broadcast из CIDR своих подсетей (prefix ≤ 30).</summary>
    public static HashSet<string> CollectKnownBroadcasts(IEnumerable<string> cidrs)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var cidr in cidrs)
        {
            if (TryGetIpv4DirectedBroadcast(cidr, out var bc))
            {
                set.Add(bc.ToString());
            }
        }

        return set;
    }

    public static bool TryGetIpv4DirectedBroadcast(string? cidr, out IPAddress broadcast)
    {
        broadcast = IPAddress.None;
        if (string.IsNullOrWhiteSpace(cidr)
            || !CidrList.TryNormalize(cidr, out var norm, out _))
        {
            return false;
        }

        var slash = norm.IndexOf('/');
        if (slash < 0
            || !IPAddress.TryParse(norm[..slash], out var network)
            || network.AddressFamily != AddressFamily.InterNetwork
            || !int.TryParse(norm[(slash + 1)..], out var prefix)
            || prefix is < 0 or > 30)
        {
            return false;
        }

        var bytes = network.GetAddressBytes();
        uint addr = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);
        var hostMask = prefix == 0 ? 0xFFFFFFFFu : (1u << (32 - prefix)) - 1u;
        var netMask = ~hostMask;
        var bc = (addr & netMask) | hostMask;
        broadcast = new IPAddress(new[]
        {
            (byte)(bc >> 24),
            (byte)(bc >> 16),
            (byte)(bc >> 8),
            (byte)bc,
        });
        return true;
    }

    public static IPAddress UnwrapMapped(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            return ip.MapToIPv4();
        }

        return ip;
    }

    /// <summary>
    /// Классификация без свёртки /24: host / ambiguous / service / linklocal / internet / private-raw.
    /// Для private вызывающий сворачивает набор через <see cref="SubnetCollapse"/>.
    /// </summary>
    public static RemoteClass ClassifyRemote(
        string? remoteAddress,
        IReadOnlyDictionary<string, IReadOnlyList<Guid>> ipToHosts,
        out IPAddress? ip,
        out string? bucketKey,
        IReadOnlySet<string>? knownBroadcasts = null)
    {
        ip = null;
        bucketKey = null;
        if (string.IsNullOrWhiteSpace(remoteAddress))
        {
            return RemoteClass.Unparsed;
        }

        if (!SubnetCollapse.TryParseIp(remoteAddress, out var parsed))
        {
            return RemoteClass.Unparsed;
        }

        ip = UnwrapMapped(parsed);
        var ipKey = ip.ToString();

        if (ipToHosts.TryGetValue(ipKey, out var hosts) && hosts.Count > 0)
        {
            if (hosts.Count == 1)
            {
                return RemoteClass.Host;
            }

            return RemoteClass.Ambiguous;
        }

        if (IsLinkLocal(ip))
        {
            return RemoteClass.LinkLocal;
        }

        if (IsServiceAddress(ip) || IsKnownSubnetBroadcast(ip, knownBroadcasts))
        {
            return RemoteClass.Service;
        }

        if (IsPublicUnicast(ip))
        {
            bucketKey = SubnetCollapse.BucketKey(ip);
            return RemoteClass.Internet;
        }

        if (IsPrivateOrLocal(ip))
        {
            return RemoteClass.Private;
        }

        return RemoteClass.Unparsed;
    }

    public static string? ResolveRemoteNodeId(
        string? remoteAddress,
        IReadOnlyDictionary<string, Guid> ipToHost,
        out string label,
        out string kind,
        out string? bucketKey,
        IReadOnlySet<string>? knownBroadcasts = null)
    {
        // Совместимость со старыми тестами: одиночный Collapse.
        var multi = ipToHost.ToDictionary(
            kv => kv.Key,
            kv => (IReadOnlyList<Guid>)new[] { kv.Value },
            StringComparer.OrdinalIgnoreCase);
        return ResolveRemoteNodeId(
            remoteAddress, multi, collapseMap: null, out label, out kind, out bucketKey, knownBroadcasts);
    }

    public static string? ResolveRemoteNodeId(
        string? remoteAddress,
        IReadOnlyDictionary<string, IReadOnlyList<Guid>> ipToHosts,
        IReadOnlyDictionary<string, string>? collapseMap,
        out string label,
        out string kind,
        out string? bucketKey,
        IReadOnlySet<string>? knownBroadcasts = null)
    {
        label = "";
        kind = "subnet";
        bucketKey = null;

        var cls = ClassifyRemote(remoteAddress, ipToHosts, out var ip, out bucketKey, knownBroadcasts);
        if (cls == RemoteClass.Unparsed || ip is null)
        {
            return null;
        }

        var ipKey = ip.ToString();
        switch (cls)
        {
            case RemoteClass.Host:
            {
                var hid = ipToHosts[ipKey][0];
                label = hid.ToString("D");
                kind = "host";
                return HostNodeId(hid);
            }
            case RemoteClass.Ambiguous:
            {
                var n = ipToHosts[ipKey].Count;
                label = $"неоднозначно: {n} хостов";
                kind = "ambiguous";
                return AmbiguousNodeId(ipKey);
            }
            case RemoteClass.Service:
                label = "Служебные (мультикаст/широковещание)";
                kind = "service";
                return ServiceId;
            case RemoteClass.LinkLocal:
                label = "Локальные адреса канала";
                kind = "linklocal";
                return LinkLocalId;
            case RemoteClass.Internet:
                label = "Интернет";
                kind = "internet";
                return InternetId;
            case RemoteClass.Private:
            {
                string display;
                if (collapseMap is not null && collapseMap.TryGetValue(ipKey, out var mapped))
                {
                    display = mapped;
                }
                else
                {
                    var collapsed = SubnetCollapse.Collapse([ipKey]);
                    display = collapsed.Count == 0 ? ipKey : collapsed[0].Display;
                }

                label = display;
                kind = "subnet";
                bucketKey = display;
                return SubnetNodeId(display);
            }
            default:
                return null;
        }
    }

    public static string HostNodeId(Guid hostId) => "h:" + hostId.ToString("D");

    public static string GroupNodeId(Guid? groupId) =>
        groupId is Guid g ? "g:" + g.ToString("D") : NoGroupId;

    public static string SubnetNodeId(string display) => "net:" + display;

    public static string AmbiguousNodeId(string ip) => AmbiguousPrefix + ip;
}

public enum RemoteClass
{
    Unparsed = 0,
    Host,
    Ambiguous,
    Service,
    LinkLocal,
    Internet,
    Private,
}
