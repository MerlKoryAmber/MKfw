using System.Text;
using MkFw.Contracts.Agent;

namespace MkFw.MsiPatch;

/// <summary>
/// Разбор/сборка MSI <c>_StringPool</c> + <c>_StringData</c> (Wine/msitools). Без msi.dll.
/// </summary>
public static class MsiStringPool
{
    public sealed record Entry(int Id, byte[] Bytes, ushort RefCount, bool IsHole);

    public static IReadOnlyList<string> ReadStrings(byte[] pool, byte[] data, out int codepage)
    {
        var entries = Parse(pool, data, out codepage);
        var enc = EncodingFor(codepage);
        return entries
            .Where(e => !e.IsHole)
            .Select(e => enc.GetString(e.Bytes))
            .ToList();
    }

    public static (byte[] Pool, byte[] Data) ReplaceExact(
        byte[] pool,
        byte[] data,
        IReadOnlyDictionary<string, string> exactReplacements,
        out int replacedCount)
    {
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(exactReplacements);

        var entries = Parse(pool, data, out var codepage).ToList();
        var enc = EncodingFor(codepage);
        replacedCount = 0;
        var map = new Dictionary<string, string>(exactReplacements, StringComparer.Ordinal);
        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (e.IsHole)
            {
                continue;
            }

            var text = enc.GetString(e.Bytes);
            if (!map.TryGetValue(text, out var next))
            {
                continue;
            }

            entries[i] = e with { Bytes = enc.GetBytes(next ?? string.Empty) };
            replacedCount++;
        }

        if (replacedCount < map.Count)
        {
            throw new InvalidOperationException(
                "В MSI не найдены заглушки свойств SERVER/CA_FINGERPRINT/TOKEN. Нужен шаблон, собранный WiX с __MKFW_*__.");
        }

        return Serialize(pool, entries, codepage);
    }

    public static (byte[] Pool, byte[] Data) ReplaceIfPresent(
        byte[] pool,
        byte[] data,
        IReadOnlyDictionary<string, string> replacements)
    {
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(replacements);
        var entries = Parse(pool, data, out var codepage).ToList();
        var enc = EncodingFor(codepage);
        var map = new Dictionary<string, string>(replacements, StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (e.IsHole)
            {
                continue;
            }

            var text = enc.GetString(e.Bytes);
            if (!map.TryGetValue(text, out var next))
            {
                continue;
            }

            entries[i] = e with { Bytes = enc.GetBytes(next ?? string.Empty) };
        }

        return Serialize(pool, entries, codepage);
    }

    public static Dictionary<string, string> PlaceholderMap(string server, string caFingerprint, string token) =>
        new(StringComparer.Ordinal)
        {
            [MsiEnrollPlaceholders.Server] = server,
            [MsiEnrollPlaceholders.CaFingerprint] = caFingerprint,
            [MsiEnrollPlaceholders.Token] = token,
        };

    public static List<Entry> Parse(byte[] pool, byte[] data, out int codepage)
    {
        if (pool.Length < 4 || pool.Length % 4 != 0)
        {
            throw new InvalidOperationException("Поток _StringPool повреждён (длина).");
        }

        var word0 = BitConverter.ToUInt16(pool, 0);
        var word1 = BitConverter.ToUInt16(pool, 2);
        codepage = word0 | ((word1 & 0x7FFF) << 16);

        var entries = new List<Entry>();
        var dataOff = 0;
        var id = 1;
        var i = 4;
        while (i + 3 < pool.Length)
        {
            var len = BitConverter.ToUInt16(pool, i);
            var refs = BitConverter.ToUInt16(pool, i + 2);
            i += 4;

            if (len == 0 && refs == 0)
            {
                entries.Add(new Entry(id++, [], 0, IsHole: true));
                continue;
            }

            int byteLen;
            if (len == 0 && refs != 0)
            {
                if (i + 3 >= pool.Length)
                {
                    throw new InvalidOperationException("Поток _StringPool: обрезанная длинная строка.");
                }

                byteLen = BitConverter.ToInt32(pool, i);
                i += 4;
                if (byteLen < 0)
                {
                    throw new InvalidOperationException("Поток _StringPool: отрицательная длина.");
                }

                var bytes = SliceData(data, ref dataOff, byteLen);
                entries.Add(new Entry(id++, bytes, refs, IsHole: false));
                continue;
            }

            byteLen = len;
            var payload = SliceData(data, ref dataOff, byteLen);
            entries.Add(new Entry(id++, payload, refs, IsHole: false));
        }

        return entries;
    }

    public static (byte[] Pool, byte[] Data) CreateNew(IReadOnlyList<string> strings, int codepage = 65001)
    {
        var enc = EncodingFor(codepage);
        var entries = strings.Select((s, i) => new Entry(i + 1, enc.GetBytes(s), 1, IsHole: false)).ToList();
        var header = new byte[4];
        return Serialize(header, entries, codepage);
    }

    private static (byte[] Pool, byte[] Data) Serialize(byte[] originalPool, List<Entry> entries, int codepage)
    {
        var longRefs = originalPool.Length >= 4 && (BitConverter.ToUInt16(originalPool, 2) & 0x8000) != 0;
        var header0 = (ushort)(codepage & 0xFFFF);
        var header1 = (ushort)((codepage >> 16) & 0x7FFF);
        if (longRefs)
        {
            header1 |= 0x8000;
        }

        using var poolMs = new MemoryStream();
        using var dataMs = new MemoryStream();
        var hw = new BinaryWriter(poolMs);
        hw.Write(header0);
        hw.Write(header1);
        foreach (var e in entries)
        {
            if (e.IsHole)
            {
                hw.Write((ushort)0);
                hw.Write((ushort)0);
                continue;
            }

            var len = e.Bytes.Length;
            var refs = e.RefCount == 0 ? (ushort)1 : e.RefCount;
            if (len > 0xFFFF)
            {
                hw.Write((ushort)0);
                hw.Write(refs);
                hw.Write(len);
            }
            else
            {
                hw.Write((ushort)len);
                hw.Write(refs);
            }

            dataMs.Write(e.Bytes, 0, e.Bytes.Length);
        }

        return (poolMs.ToArray(), dataMs.ToArray());
    }

    private static byte[] SliceData(byte[] data, ref int offset, int length)
    {
        if (length == 0)
        {
            return [];
        }

        if (offset < 0 || offset + length > data.Length)
        {
            throw new InvalidOperationException("Поток _StringData короче, чем описывает _StringPool.");
        }

        var slice = data.AsSpan(offset, length).ToArray();
        offset += length;
        return slice;
    }

    public static Encoding EncodingFor(int codepage)
    {
        if (codepage is 0 or 1 or 65001)
        {
            return Encoding.UTF8;
        }

        try
        {
            return Encoding.GetEncoding(codepage);
        }
        catch (ArgumentException)
        {
            return Encoding.UTF8;
        }
        catch (NotSupportedException)
        {
            return Encoding.UTF8;
        }
    }
}
