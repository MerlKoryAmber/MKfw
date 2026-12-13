using System.Net;
using System.Net.Sockets;

namespace MkFw.Server.Agents.Apply;

/// <summary>Разрешение удалённого адреса в узел карты: хост / подсеть / Интернет.</summary>
public static class ConnectionMapEndpoint
{
    public const string InternetId = "internet";
    public const string NoGroupId = "g:none";

    public static bool IsPublicUnicast(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || IsPrivateOrLocal(ip))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b.Length == 4 && b[0] >= 224)
            {
                return false; // multicast / reserved
            }
        }

        return true;
    }

    /// <summary>RFC1918 / link-local / ULA — без опоры на IPAddress.IsPrivate (различия runtime).</summary>
    public static bool IsPrivateOrLocal(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
        {
            if (b[0] == 10) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 127) return true;
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
        {
            if (ip.IsIPv6LinkLocal) return true;
            // fc00::/7 ULA
            if ((b[0] & 0xfe) == 0xfc) return true;
            // ::1
            if (IPAddress.IsLoopback(ip)) return true;
            return false;
        }

        return false;
    }

    public static string? ResolveRemoteNodeId(
        string? remoteAddress,
        IReadOnlyDictionary<string, Guid> ipToHost,
        out string label,
        out string kind,
        out string? bucketKey)
    {
        label = "";
        kind = "subnet";
        bucketKey = null;
        if (string.IsNullOrWhiteSpace(remoteAddress))
        {
            return null;
        }

        if (!SubnetCollapse.TryParseIp(remoteAddress, out var ip))
        {
            return null;
        }

        var ipKey = ip.ToString();
        if (ipToHost.TryGetValue(ipKey, out var hostId))
        {
            label = hostId.ToString("D");
            kind = "host";
            return HostNodeId(hostId);
        }

        if (IsPublicUnicast(ip))
        {
            label = "Интернет";
            kind = "internet";
            bucketKey = SubnetCollapse.BucketKey(ip);
            return InternetId;
        }

        var collapsed = SubnetCollapse.Collapse([ipKey]);
        if (collapsed.Count == 0)
        {
            return null;
        }

        var display = collapsed[0].Display;
        label = display;
        kind = "subnet";
        bucketKey = display;
        return SubnetNodeId(display);
    }

    public static string HostNodeId(Guid hostId) => "h:" + hostId.ToString("D");

    public static string GroupNodeId(Guid? groupId) =>
        groupId is Guid g ? "g:" + g.ToString("D") : NoGroupId;

    public static string SubnetNodeId(string display) => "net:" + display;
}
