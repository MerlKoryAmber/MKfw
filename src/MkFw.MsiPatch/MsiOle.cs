using OpenMcdf;

namespace MkFw.MsiPatch;

internal static class MsiOle
{
    public static void UpdateStringStreams(string msiPath, Func<byte[], byte[], (byte[] Pool, byte[] Data)> update)
    {
        using var root = RootStorage.Open(msiPath, FileMode.Open, FileAccess.ReadWrite);
        using var poolStream = OpenLogical(root, "_StringPool");
        using var dataStream = OpenLogical(root, "_StringData");
        var pool = ReadAll(poolStream);
        var data = ReadAll(dataStream);
        var (newPool, newData) = update(pool, data);
        WriteAll(poolStream, newPool);
        WriteAll(dataStream, newData);
        root.Flush();
    }

    public static (byte[] Pool, byte[] Data) ReadStringStreams(string msiPath)
    {
        using var root = RootStorage.OpenRead(msiPath);
        using var poolStream = OpenLogical(root, "_StringPool");
        using var dataStream = OpenLogical(root, "_StringData");
        return (ReadAll(poolStream), ReadAll(dataStream));
    }

    public static Dictionary<string, byte[]> ReadLogicalStreams(string msiPath)
    {
        using var root = RootStorage.OpenRead(msiPath);
        var map = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        CollectStreams(root, map);
        return map;
    }

    private static void CollectStreams(Storage storage, Dictionary<string, byte[]> map)
    {
        foreach (var entry in storage.EnumerateEntries())
        {
            if (entry.Type == EntryType.Storage)
            {
                CollectStreams(storage.OpenStorage(entry.Name), map);
                continue;
            }

            if (entry.Type != EntryType.Stream)
            {
                continue;
            }

            var key = MsiStreamName.DecodeLogical(entry.Name);
            using var stream = storage.OpenStream(entry.Name);
            map[key] = ReadAll(stream);
        }
    }

    private static CfbStream OpenLogical(RootStorage root, string logicalName)
    {
        var table = MsiStreamName.Encode(logicalName, asTable: true);
        var nontable = MsiStreamName.Encode(logicalName, asTable: false);
        foreach (var candidate in new[] { table, nontable, logicalName })
        {
            if (root.TryOpenStream(candidate, out var hit) && hit is not null)
            {
                return hit;
            }
        }

        foreach (var entry in root.EnumerateEntries())
        {
            if (entry.Type != EntryType.Stream)
            {
                continue;
            }

            if (!string.Equals(MsiStreamName.DecodeLogical(entry.Name), logicalName, StringComparison.Ordinal))
            {
                continue;
            }

            return root.OpenStream(entry.Name);
        }

        throw new InvalidOperationException($"MSI: нет потока {logicalName} (кодировка имён Windows Installer).");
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
