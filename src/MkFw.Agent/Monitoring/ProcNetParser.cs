using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace MkFw.Agent.Monitoring;

/// <summary>Разбор /proc/net/{tcp,tcp6,udp,udp6} (Linux).</summary>
public static class ProcNetParser
{
    public sealed record SocketRow(
        string Protocol,
        IPAddress LocalAddress,
        int LocalPort,
        IPAddress RemoteAddress,
        int RemotePort,
        int State,
        ulong Inode);

    public static IReadOnlyList<SocketRow> Parse(string content, string protocol)
    {
        ArgumentNullException.ThrowIfNull(content);
        var result = new List<SocketRow>();
        using var reader = new StringReader(content);
        _ = reader.ReadLine(); // header
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            if (!TryParseLine(line, protocol, out var row))
            {
                continue;
            }

            result.Add(row);
        }

        return result;
    }

    public static bool TryParseLine(string line, string protocol, out SocketRow row)
    {
        row = null!;
        var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 10)
        {
            return false;
        }

        // local_address remote_address st ... inode
        if (!TryParseEndpoint(parts[1], out var localIp, out var localPort))
        {
            return false;
        }

        if (!TryParseEndpoint(parts[2], out var remoteIp, out var remotePort))
        {
            return false;
        }

        if (!int.TryParse(parts[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var state))
        {
            return false;
        }

        if (!ulong.TryParse(parts[9], NumberStyles.Integer, CultureInfo.InvariantCulture, out var inode))
        {
            return false;
        }

        row = new SocketRow(protocol, localIp, localPort, remoteIp, remotePort, state, inode);
        return true;
    }

    public static bool TryParseEndpoint(string token, out IPAddress address, out int port)
    {
        address = IPAddress.None;
        port = 0;
        var colon = token.LastIndexOf(':');
        if (colon <= 0)
        {
            return false;
        }

        var addrHex = token[..colon];
        var portHex = token[(colon + 1)..];
        if (!int.TryParse(portHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out port))
        {
            return false;
        }

        try
        {
            address = ParseHexAddress(addrHex);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Адрес в /proc — little-endian по словам (IPv4: 4 байта LE; IPv6: 4 слова LE).</summary>
    public static IPAddress ParseHexAddress(string hex)
    {
        if (hex.Length == 8)
        {
            var value = uint.Parse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            var bytes = BitConverter.GetBytes(value);
            return new IPAddress(bytes);
        }

        if (hex.Length == 32)
        {
            var bytes = new byte[16];
            for (var i = 0; i < 4; i++)
            {
                var word = uint.Parse(hex.AsSpan(i * 8, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                var le = BitConverter.GetBytes(word);
                Buffer.BlockCopy(le, 0, bytes, i * 4, 4);
            }

            return new IPAddress(bytes);
        }

        throw new FormatException("Неожиданная длина адреса в /proc/net.");
    }

    public static string FormatAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6
            && address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4().ToString();
        }

        return address.ToString();
    }
}
