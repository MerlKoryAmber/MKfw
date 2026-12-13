using System.Buffers.Binary;
using System.Text;
using OpenMcdf;

namespace MkFw.MsiPatch;

/// <summary>PackageCode в SummaryInformation — детерминированный GUID (кэш Windows Installer).</summary>
public static class MsiSummaryInfo
{
    public const int PidRevNumber = 9;
    private const ushort VtLpstr = 30;
    private const ushort VtLpWstr = 31;
    private const string SummaryName = "\u0005SummaryInformation";

    public static Guid SetPackageCode(string msiPath, Guid packageCode)
    {
        using var root = RootStorage.Open(msiPath, FileMode.Open, FileAccess.ReadWrite);
        using var stream = OpenSummary(root);
        var data = ReadAll(stream);
        var updated = ReplacePackageCode(data, packageCode);
        WriteAll(stream, updated);
        root.Flush();
        return packageCode;
    }

    public static Guid RotatePackageCode(string msiPath) => SetPackageCode(msiPath, Guid.NewGuid());

    public static Guid? TryReadPackageCode(string msiPath)
    {
        using var root = RootStorage.OpenRead(msiPath);
        using var stream = OpenSummary(root);
        return TryReadPackageCode(ReadAll(stream));
    }

    public static Guid? TryReadPackageCode(byte[] summary)
    {
        if (!TryGetProperty(summary, PidRevNumber, out var vt, out var payload))
        {
            return ParseFirstGuid(summary);
        }

        var text = vt == VtLpWstr
            ? Encoding.Unicode.GetString(payload).TrimEnd('\0')
            : Encoding.ASCII.GetString(payload).TrimEnd('\0');
        return Guid.TryParse(text.Trim('{', '}'), out var g) ? g : ParseFirstGuid(summary);
    }

    public static byte[] ReplacePackageCode(byte[] summary, Guid packageCode)
    {
        var formatted = "{" + packageCode.ToString("D").ToUpperInvariant() + "}";
        if (TryGetProperty(summary, PidRevNumber, out var vt, out var payload, out var valueAbs, out var valueLen))
        {
            byte[] nextBytes;
            if (vt == VtLpWstr)
            {
                nextBytes = Encoding.Unicode.GetBytes(formatted + "\0");
            }
            else
            {
                nextBytes = Encoding.ASCII.GetBytes(formatted + "\0");
            }

            if (nextBytes.Length != valueLen)
            {
                return ReplaceGuidText(summary, formatted);
            }

            var copy = (byte[])summary.Clone();
            Buffer.BlockCopy(nextBytes, 0, copy, valueAbs, nextBytes.Length);
            return copy;
        }

        return ReplaceGuidText(summary, formatted);
    }

    private static byte[] ReplaceGuidText(byte[] summary, string formatted)
    {
        var ascii = Encoding.ASCII.GetBytes(formatted);
        var copy = (byte[])summary.Clone();
        for (var i = 0; i <= copy.Length - ascii.Length; i++)
        {
            if (copy[i] != (byte)'{')
            {
                continue;
            }

            var span = copy.AsSpan(i, ascii.Length);
            if (LooksLikeGuidBraces(span))
            {
                ascii.CopyTo(span);
                return copy;
            }
        }

        throw new InvalidOperationException("В SummaryInformation MSI нет PackageCode (PID_REVNUMBER).");
    }

    private static bool LooksLikeGuidBraces(ReadOnlySpan<byte> span)
    {
        if (span.Length != 38 || span[0] != (byte)'{' || span[37] != (byte)'}')
        {
            return false;
        }

        for (var i = 1; i < 37; i++)
        {
            var c = span[i];
            if (i is 9 or 14 or 19 or 24)
            {
                if (c != (byte)'-')
                {
                    return false;
                }

                continue;
            }

            var hex = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
            if (!hex)
            {
                return false;
            }
        }

        return true;
    }

    private static Guid? ParseFirstGuid(byte[] summary)
    {
        for (var i = 0; i <= summary.Length - 38; i++)
        {
            if (!LooksLikeGuidBraces(summary.AsSpan(i, 38)))
            {
                continue;
            }

            var s = Encoding.ASCII.GetString(summary, i, 38);
            if (Guid.TryParse(s, out var g))
            {
                return g;
            }
        }

        return null;
    }

    private static bool TryGetProperty(byte[] data, int propId, out ushort vt, out byte[] payload) =>
        TryGetProperty(data, propId, out vt, out payload, out _, out _);

    private static bool TryGetProperty(
        byte[] data,
        int propId,
        out ushort vt,
        out byte[] payload,
        out int valueAbs,
        out int valueLen)
    {
        vt = 0;
        payload = [];
        valueAbs = 0;
        valueLen = 0;
        if (data.Length < 48 || BinaryPrimitives.ReadUInt16LittleEndian(data) != 0xFFFE)
        {
            return false;
        }

        var sectionCount = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(24));
        if (sectionCount < 1)
        {
            return false;
        }

        var sectionOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(44));
        if (sectionOffset < 0 || sectionOffset + 8 > data.Length)
        {
            return false;
        }

        var cProps = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(sectionOffset + 4));
        var table = sectionOffset + 8;
        for (var i = 0; i < cProps; i++)
        {
            var row = table + (i * 8);
            if (row + 8 > data.Length)
            {
                return false;
            }

            var id = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(row));
            var rel = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(row + 4));
            if (id != propId)
            {
                continue;
            }

            var abs = sectionOffset + rel;
            if (abs + 4 > data.Length)
            {
                return false;
            }

            vt = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(abs));
            if (vt is not (VtLpstr or VtLpWstr))
            {
                return false;
            }

            if (abs + 8 > data.Length)
            {
                return false;
            }

            var size = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(abs + 4));
            var start = abs + 8;
            if (size < 0 || start + size > data.Length)
            {
                return false;
            }

            payload = data.AsSpan(start, size).ToArray();
            valueAbs = start;
            valueLen = size;
            return true;
        }

        return false;
    }

    private static CfbStream OpenSummary(RootStorage root)
    {
        if (root.TryOpenStream(SummaryName, out var hit) && hit is not null)
        {
            return hit;
        }

        foreach (var entry in root.EnumerateEntries())
        {
            if (entry.Type == EntryType.Stream && entry.Name.Contains("SummaryInformation", StringComparison.Ordinal))
            {
                return root.OpenStream(entry.Name);
            }
        }

        throw new InvalidOperationException("MSI: нет потока SummaryInformation.");
    }

    private static byte[] ReadAll(Stream stream)
    {
        stream.Position = 0;
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    private static void WriteAll(Stream stream, byte[] bytes)
    {
        stream.Position = 0;
        stream.SetLength(0);
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush();
    }
}
