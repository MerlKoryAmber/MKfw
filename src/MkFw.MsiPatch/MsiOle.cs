using OpenMcdf;

namespace MkFw.MsiPatch;

internal static class MsiOle
{
    public static void UpdateStringStreams(string msiPath, Func<byte[], byte[], (byte[] Pool, byte[] Data)> update)
    {
        using var root = RootStorage.Open(msiPath, FileMode.Open, FileAccess.ReadWrite);
        using var poolStream = OpenRequired(root, "_StringPool");
        using var dataStream = OpenRequired(root, "_StringData");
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
        using var poolStream = OpenRequired(root, "_StringPool");
        using var dataStream = OpenRequired(root, "_StringData");
        return (ReadAll(poolStream), ReadAll(dataStream));
    }

    public static void WriteStringStreams(string msiPath, byte[] pool, byte[] data)
    {
        using var root = RootStorage.Create(msiPath);
        using (var poolStream = root.CreateStream("_StringPool"))
        {
            poolStream.Write(pool, 0, pool.Length);
        }

        using (var dataStream = root.CreateStream("_StringData"))
        {
            dataStream.Write(data, 0, data.Length);
        }
    }

    private static CfbStream OpenRequired(RootStorage root, string name)
    {
        try
        {
            return root.OpenStream(name);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"MSI: нет потока {name}.", ex);
        }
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
