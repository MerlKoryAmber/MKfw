using System.Net;
using System.Net.Sockets;
using MkFw.Contracts.Apply;

namespace MkFw.Server.Agents.Apply;

/// <summary>Свёртка адресов в /24 (IPv4) или /64 (IPv6); одиночный адрес — как есть.</summary>
public static class SubnetCollapse
{
    public static IReadOnlyList<CollapsedAddress> Collapse(IEnumerable<string> addresses)
    {
        var buckets = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in addresses)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var t = raw.Trim();
            var pct = t.IndexOf('%');
            if (pct >= 0)
            {
                t = t[..pct];
            }

            if (!IPAddress.TryParse(t, out var ip))
            {
                continue;
            }

            var key = BucketKey(ip);
            if (!buckets.TryGetValue(key, out var set))
            {
                set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                buckets[key] = set;
            }

            set.Add(ip.ToString());
        }

        var list = new List<CollapsedAddress>();
        foreach (var (key, ips) in buckets.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (ips.Count == 1)
            {
                var only = ips.First();
                list.Add(new CollapsedAddress(only, only, ips.Count));
            }
            else
            {
                list.Add(new CollapsedAddress(key, key, ips.Count));
            }
        }

        return list;
    }

    public static string BucketKey(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            bytes[3] = 0;
            return $"{new IPAddress(bytes)}/24";
        }

        // /64 — обнулить последние 8 байт
        for (var i = 8; i < bytes.Length; i++)
        {
            bytes[i] = 0;
        }

        return $"{new IPAddress(bytes)}/64";
    }

    public static bool TryParseIp(string? raw, out IPAddress ip)
    {
        ip = IPAddress.None;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var t = raw.Trim();
        var pct = t.IndexOf('%');
        if (pct >= 0)
        {
            t = t[..pct];
        }

        var slash = t.IndexOf('/');
        if (slash >= 0)
        {
            t = t[..slash];
        }

        return IPAddress.TryParse(t, out ip!);
    }

    /// <summary>Адрес/CIDR строки сводки пересекается с cidr (для own-subnet / allow).</summary>
    public static bool OverlapsCidr(string displayOrCidr, string cidr)
    {
        if (!CidrList.TryNormalize(cidr, out var normCidr, out _))
        {
            return false;
        }

        if (TryParseIp(displayOrCidr, out var single)
            && !displayOrCidr.Contains('/', StringComparison.Ordinal))
        {
            return CidrList.ContainsIp(normCidr, single);
        }

        if (!CidrList.TryNormalize(displayOrCidr, out var left, out _))
        {
            return false;
        }

        // Грубая проверка: сетевой адрес одной сети лежит в другой или совпадает префикс слабее.
        if (!TryParseIp(left, out var leftNet) || !TryParseIp(normCidr, out var rightNet))
        {
            return false;
        }

        return CidrList.ContainsIp(normCidr, leftNet) || CidrList.ContainsIp(left, rightNet);
    }
}

public sealed record CollapsedAddress(string Display, string MatchKey, int UniqueIpCount);
