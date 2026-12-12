using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;

namespace MkFw.Contracts.Apply;

/// <summary>Набор IP-диапазонов одного семейства: вычитание CIDR и сериализация для Windows.</summary>
public sealed class IpRangeSet
{
    private readonly AddressFamily _family;
    private readonly List<(BigInteger Start, BigInteger End)> _ranges = [];

    private IpRangeSet(AddressFamily family) => _family = family;

    public AddressFamily Family => _family;

    public int RangeCount => _ranges.Count;

    public bool IsEmpty => _ranges.Count == 0;

    public static IpRangeSet Empty(AddressFamily family) => new(family);

    /// <summary>Весь диапазон семейства (*).</summary>
    public static IpRangeSet Any(AddressFamily family)
    {
        var s = new IpRangeSet(family);
        s._ranges.Add((BigInteger.Zero, MaxValue(family)));
        return s;
    }

    public static bool TryFromCidr(string? cidr, out IpRangeSet set, out string? errorRu)
    {
        set = Empty(AddressFamily.InterNetwork);
        errorRu = null;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            set = Any(AddressFamily.InterNetwork);
            return true;
        }

        if (!CidrList.TryNormalize(cidr, out var norm, out errorRu))
        {
            return false;
        }

        var slash = norm.IndexOf('/');
        var ip = IPAddress.Parse(norm[..slash]);
        var prefix = int.Parse(norm[(slash + 1)..], CultureInfo.InvariantCulture);
        set = new IpRangeSet(ip.AddressFamily);
        var (start, end) = CidrToRange(ip, prefix);
        set._ranges.Add((start, end));
        return true;
    }

    public IpRangeSet Clone()
    {
        var c = new IpRangeSet(_family);
        c._ranges.AddRange(_ranges);
        return c;
    }

    public void SubtractCidr(string cidr)
    {
        if (!CidrList.TryNormalize(cidr, out var norm, out _))
        {
            return;
        }

        var slash = norm.IndexOf('/');
        var ip = IPAddress.Parse(norm[..slash]);
        if (ip.AddressFamily != _family)
        {
            return;
        }

        var prefix = int.Parse(norm[(slash + 1)..], CultureInfo.InvariantCulture);
        var (subStart, subEnd) = CidrToRange(ip, prefix);
        SubtractRange(subStart, subEnd);
    }

    public void SubtractIp(IPAddress ip)
    {
        if (ip.AddressFamily != _family)
        {
            return;
        }

        var v = ToBig(ip);
        SubtractRange(v, v);
    }

    public void IntersectWith(IpRangeSet other)
    {
        if (other._family != _family)
        {
            _ranges.Clear();
            return;
        }

        var result = new List<(BigInteger, BigInteger)>();
        foreach (var (a0, a1) in _ranges)
        {
            foreach (var (b0, b1) in other._ranges)
            {
                var s = a0 > b0 ? a0 : b0;
                var e = a1 < b1 ? a1 : b1;
                if (s <= e)
                {
                    result.Add((s, e));
                }
            }
        }

        _ranges.Clear();
        _ranges.AddRange(Merge(result));
    }

    /// <summary>Вычитание другого набора (для деления запрета по адресам разрешения).</summary>
    public void ExceptWith(IpRangeSet other)
    {
        if (other._family != _family)
        {
            return;
        }

        foreach (var (s, e) in other._ranges.ToList())
        {
            SubtractRange(s, e);
        }
    }

    public void UnionWith(IpRangeSet other)
    {
        if (other._family != _family)
        {
            return;
        }

        _ranges.AddRange(other._ranges);
        var merged = Merge(_ranges.ToList());
        _ranges.Clear();
        _ranges.AddRange(merged);
    }

    public bool Overlaps(IpRangeSet other)
    {
        if (other._family != _family)
        {
            return false;
        }

        foreach (var (a0, a1) in _ranges)
        {
            foreach (var (b0, b1) in other._ranges)
            {
                if (a0 <= b1 && b0 <= a1)
                {
                    return true;
                }
            }
        }

        return false;
    }

    public bool CoversEntireFamily()
    {
        if (_ranges.Count != 1)
        {
            return false;
        }

        return _ranges[0].Start == BigInteger.Zero && _ranges[0].End == MaxValue(_family);
    }

    /// <summary>
    /// Строки RemoteAddresses для Windows; при &gt; maxAddresses — несколько чанков.
    /// </summary>
    public IReadOnlyList<string> ToWindowsAddressChunks(int maxAddresses = WindowsFirewallRuleSpec.MaxAddressesPerRule)
    {
        if (_ranges.Count == 0)
        {
            return [];
        }

        if (CoversEntireFamily())
        {
            return ["*"];
        }

        var tokens = new List<string>();
        foreach (var (start, end) in _ranges)
        {
            tokens.Add(FormatRange(start, end));
        }

        if (tokens.Count <= maxAddresses)
        {
            return [string.Join(',', tokens)];
        }

        var chunks = new List<string>();
        for (var i = 0; i < tokens.Count; i += maxAddresses)
        {
            var slice = tokens.Skip(i).Take(maxAddresses);
            chunks.Add(string.Join(',', slice));
        }

        return chunks;
    }

    private void SubtractRange(BigInteger subStart, BigInteger subEnd)
    {
        var next = new List<(BigInteger, BigInteger)>();
        foreach (var (start, end) in _ranges)
        {
            if (subEnd < start || subStart > end)
            {
                next.Add((start, end));
                continue;
            }

            if (subStart > start)
            {
                next.Add((start, subStart - 1));
            }

            if (subEnd < end)
            {
                next.Add((subEnd + 1, end));
            }
        }

        _ranges.Clear();
        _ranges.AddRange(Merge(next));
    }

    private static List<(BigInteger, BigInteger)> Merge(List<(BigInteger Start, BigInteger End)> ranges)
    {
        if (ranges.Count == 0)
        {
            return ranges;
        }

        ranges.Sort((a, b) => a.Start.CompareTo(b.Start));
        var result = new List<(BigInteger, BigInteger)> { ranges[0] };
        for (var i = 1; i < ranges.Count; i++)
        {
            var (s, e) = ranges[i];
            var last = result[^1];
            if (s <= last.Item2 + 1)
            {
                result[^1] = (last.Item1, e > last.Item2 ? e : last.Item2);
            }
            else
            {
                result.Add((s, e));
            }
        }

        return result;
    }

    private string FormatRange(BigInteger start, BigInteger end)
    {
        if (start == end)
        {
            return FromBig(start).ToString();
        }

        // пытаемся CIDR
        if (TryAsCidr(start, end, out var cidr))
        {
            return cidr;
        }

        return $"{FromBig(start)}-{FromBig(end)}";
    }

    private bool TryAsCidr(BigInteger start, BigInteger end, out string cidr)
    {
        cidr = "";
        var maxBits = _family == AddressFamily.InterNetwork ? 32 : 128;
        var size = end - start + 1;
        // size должен быть степенью 2
        if (size <= 0 || (size & (size - 1)) != 0)
        {
            return false;
        }

        var hostBits = 0;
        var t = size;
        while (t > 1)
        {
            t >>= 1;
            hostBits++;
        }

        var prefix = maxBits - hostBits;
        // start выровнен по размеру блока
        if ((start & (size - 1)) != 0)
        {
            return false;
        }

        cidr = $"{FromBig(start)}/{prefix.ToString(CultureInfo.InvariantCulture)}";
        return true;
    }

    private static (BigInteger Start, BigInteger End) CidrToRange(IPAddress network, int prefix)
    {
        var maxBits = network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var baseVal = ToBig(network);
        // выровнять сеть
        var hostBits = maxBits - prefix;
        BigInteger mask;
        if (hostBits >= maxBits)
        {
            mask = BigInteger.Zero;
        }
        else
        {
            mask = (BigInteger.One << maxBits) - (BigInteger.One << hostBits);
        }

        // для IPv4/v6 BigInteger от байт — big-endian без знака
        var start = baseVal & mask;
        var end = start + (BigInteger.One << hostBits) - 1;
        return (start, end);
    }

    private static BigInteger MaxValue(AddressFamily family) =>
        family == AddressFamily.InterNetwork
            ? (BigInteger.One << 32) - 1
            : (BigInteger.One << 128) - 1;

    private static BigInteger ToBig(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        // BigInteger ожидает little-endian + знак
        var le = new byte[bytes.Length + 1];
        for (var i = 0; i < bytes.Length; i++)
        {
            le[i] = bytes[bytes.Length - 1 - i];
        }

        return new BigInteger(le);
    }

    private IPAddress FromBig(BigInteger value)
    {
        var byteLen = _family == AddressFamily.InterNetwork ? 4 : 16;
        var le = value.ToByteArray(); // little-endian, может с лишним нулём
        var be = new byte[byteLen];
        for (var i = 0; i < byteLen && i < le.Length; i++)
        {
            be[byteLen - 1 - i] = le[i];
        }

        return new IPAddress(be);
    }
}
