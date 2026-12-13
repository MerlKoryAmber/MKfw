using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace MkFw.Server.Auth.Ad;

/// <summary>
/// Портативный кодек SID (Windows SecurityIdentifier недоступен на Linux — сервер MK FW).
/// Формат: S-R-I-SA… (revision, identifier authority, subauthorities).
/// </summary>
public static class SidCodec
{
    public static string? ToString(byte[]? raw)
    {
        if (raw is null || raw.Length < 8)
        {
            return null;
        }

        try
        {
            var revision = raw[0];
            var subCount = raw[1];
            if (raw.Length < 8 + subCount * 4)
            {
                return null;
            }

            long authority = 0;
            for (var i = 2; i < 8; i++)
            {
                authority = (authority << 8) | raw[i];
            }

            var sb = new StringBuilder();
            sb.Append("S-").Append(revision).Append('-').Append(authority);
            for (var i = 0; i < subCount; i++)
            {
                var sa = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(8 + i * 4, 4));
                sb.Append('-').Append(sa);
            }

            return sb.ToString();
        }
        catch
        {
            return null;
        }
    }

    public static byte[]? ToBytes(string? sidText)
    {
        if (string.IsNullOrWhiteSpace(sidText) || !sidText.StartsWith("S-", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var parts = sidText.Split('-', StringSplitOptions.RemoveEmptyEntries);
        // S, revision, authority, sub...
        if (parts.Length < 3)
        {
            return null;
        }

        try
        {
            var revision = byte.Parse(parts[1], CultureInfo.InvariantCulture);
            var authority = long.Parse(parts[2], CultureInfo.InvariantCulture);
            var subCount = parts.Length - 3;
            if (subCount > 15)
            {
                return null;
            }

            var raw = new byte[8 + subCount * 4];
            raw[0] = revision;
            raw[1] = (byte)subCount;
            for (var i = 5; i >= 0; i--)
            {
                raw[2 + (5 - i)] = (byte)((authority >> (i * 8)) & 0xFF);
            }

            for (var i = 0; i < subCount; i++)
            {
                var sa = uint.Parse(parts[3 + i], CultureInfo.InvariantCulture);
                BinaryPrimitives.WriteUInt32LittleEndian(raw.AsSpan(8 + i * 4, 4), sa);
            }

            return raw;
        }
        catch
        {
            return null;
        }
    }

    public static string? ToLdapFilterHex(string sidText)
    {
        var bytes = ToBytes(sidText);
        if (bytes is null)
        {
            return null;
        }

        return string.Concat(bytes.Select(b => "\\" + b.ToString("X2", CultureInfo.InvariantCulture)));
    }
}
