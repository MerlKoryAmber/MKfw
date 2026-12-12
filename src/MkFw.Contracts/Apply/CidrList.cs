using System.Net;
using System.Net.Sockets;

namespace MkFw.Contracts.Apply;

/// <summary>Список CIDR/IP через запятую или перевод строки.</summary>
public static class CidrList
{
    public static bool TryParse(string? raw, out IReadOnlyList<string> cidrs, out string? errorRu)
    {
        cidrs = [];
        errorRu = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        var list = new List<string>();
        foreach (var token in Split(raw))
        {
            if (!TryNormalize(token, out var norm, out var err))
            {
                errorRu = err;
                return false;
            }

            list.Add(norm);
        }

        cidrs = list;
        return true;
    }

    public static IEnumerable<string> Split(string raw) =>
        raw.Split([',', ';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public static bool TryNormalize(string token, out string normalized, out string? errorRu)
    {
        normalized = string.Empty;
        errorRu = null;
        var t = token.Trim();
        if (t.Length == 0)
        {
            errorRu = "Пустой адрес.";
            return false;
        }

        if (string.Equals(t, ApplyConstants.OwnSubnetMacro, StringComparison.Ordinal))
        {
            normalized = ApplyConstants.OwnSubnetMacro;
            return true;
        }

        string addrPart;
        int? prefix;
        var slash = t.IndexOf('/');
        if (slash < 0)
        {
            addrPart = t;
            prefix = null;
        }
        else
        {
            addrPart = t[..slash];
            if (!int.TryParse(t[(slash + 1)..], out var p) || p < 0)
            {
                errorRu = $"Некорректный префикс: «{t}».";
                return false;
            }

            prefix = p;
        }

        if (!IPAddress.TryParse(addrPart, out var ip))
        {
            errorRu = $"Некорректный IP/CIDR: «{t}».";
            return false;
        }

        var maxPrefix = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var usePrefix = prefix ?? maxPrefix;
        if (usePrefix > maxPrefix)
        {
            errorRu = $"Префикс больше допустимого для {(ip.AddressFamily == AddressFamily.InterNetwork ? "IPv4" : "IPv6")}: «{t}».";
            return false;
        }

        normalized = $"{ip}/{usePrefix}";
        return true;
    }

    public static bool ContainsIp(string cidr, IPAddress ip)
    {
        if (!TryNormalize(cidr, out var norm, out _))
        {
            return false;
        }

        var slash = norm.IndexOf('/');
        var network = IPAddress.Parse(norm[..slash]);
        var prefix = int.Parse(norm[(slash + 1)..]);
        if (network.AddressFamily != ip.AddressFamily)
        {
            return false;
        }

        var netBytes = network.GetAddressBytes();
        var ipBytes = ip.GetAddressBytes();
        var fullBytes = prefix / 8;
        var remBits = prefix % 8;
        for (var i = 0; i < fullBytes; i++)
        {
            if (netBytes[i] != ipBytes[i]) return false;
        }

        if (remBits == 0) return true;
        var mask = (byte)(0xFF << (8 - remBits));
        return (netBytes[fullBytes] & mask) == (ipBytes[fullBytes] & mask);
    }

    /// <summary>fe80::/10 — link-local IPv6 (не «своя подсеть» для политик).</summary>
    public static bool IsIpv6LinkLocal(string cidrOrIp)
    {
        var t = cidrOrIp;
        var pct = t.IndexOf('%');
        if (pct >= 0) t = t[..pct];
        var slash = t.IndexOf('/');
        var addrPart = slash < 0 ? t : t[..slash];
        if (!IPAddress.TryParse(addrPart, out var ip)
            || ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }

        var bytes = ip.GetAddressBytes();
        // fe80::/10 → первые 10 бит: 1111 1110 10xx xxxx
        return (bytes[0] == 0xFE) && ((bytes[1] & 0xC0) == 0x80);
    }
}
