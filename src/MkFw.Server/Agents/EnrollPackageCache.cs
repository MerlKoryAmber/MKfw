using System.Security.Cryptography;
using System.Text;
using MkFw.Server.IO;

namespace MkFw.Server.Agents;

/// <summary>Кэш пакетов enroll: ключ токен+формат+версия+хэш адреса/CA, уникальный .tmp, зачистка.</summary>
public static class EnrollPackageCache
{
    public static string DirectoryPath(string dataDir) =>
        Path.Combine(dataDir, "enroll-packages");

    public static string FileKey(Guid tokenId, EnrollPackageFormat format, string version, string address, string caFingerprint)
    {
        var material = address.Trim() + "\n" + caFingerprint.Trim();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material)))
            .ToLowerInvariant()[..16];
        return $"{tokenId:N}-{format}-{hash}-{version}";
    }

    public static string CacheFile(string cacheDir, string fileKey) =>
        Path.Combine(cacheDir, fileKey + ".bin");

    public static string UniqueTempPath(string cacheDir, string fileKey) =>
        Path.Combine(cacheDir, fileKey + "." + Guid.NewGuid().ToString("N") + ".tmp");

    public static async Task<byte[]?> TryReadFreshAsync(string cacheFile, int ttlMinutes, CancellationToken cancellationToken)
    {
        try
        {
            if (!File.Exists(cacheFile))
            {
                return null;
            }

            if (DateTime.UtcNow - File.GetLastWriteTimeUtc(cacheFile) >= TimeSpan.FromMinutes(Math.Max(1, ttlMinutes)))
            {
                return null;
            }

            return await File.ReadAllBytesAsync(cacheFile, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or IOException)
        {
            return null;
        }
    }

    public static void PurgeToken(string dataDir, Guid tokenId)
    {
        var dir = DirectoryPath(dataDir);
        if (!Directory.Exists(dir))
        {
            return;
        }

        var prefix = tokenId.ToString("N");
        foreach (var file in Directory.GetFiles(dir))
        {
            var name = Path.GetFileName(file);
            if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                TryDelete(file);
            }
        }
    }

    public static void PurgeInvalidTokens(string dataDir, IEnumerable<Guid> validTokenIds)
    {
        var dir = DirectoryPath(dataDir);
        if (!Directory.Exists(dir))
        {
            return;
        }

        var valid = validTokenIds as ISet<Guid> ?? validTokenIds.ToHashSet();
        foreach (var file in Directory.GetFiles(dir))
        {
            var name = Path.GetFileName(file);
            if (name.Length < 32 || !Guid.TryParseExact(name[..32], "N", out var tokenId))
            {
                continue;
            }

            if (!valid.Contains(tokenId))
            {
                TryDelete(file);
            }
        }
    }

    public static void Prune(string cacheDir, Guid tokenId, EnrollPackageFormat format, string keepKey, int ttlMinutes)
    {
        if (!Directory.Exists(cacheDir))
        {
            return;
        }

        var ttl = TimeSpan.FromMinutes(Math.Max(1, ttlMinutes));
        var now = DateTime.UtcNow;
        var tokenPrefix = tokenId.ToString("N") + "-" + format;
        foreach (var file in Directory.GetFiles(cacheDir))
        {
            var name = Path.GetFileName(file);
            var expired = now - File.GetLastWriteTimeUtc(file) >= ttl;
            var isTmp = name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase);
            var staleVersion = !isTmp
                               && name.StartsWith(tokenPrefix, StringComparison.OrdinalIgnoreCase)
                               && !name.StartsWith(keepKey, StringComparison.OrdinalIgnoreCase);
            if (expired || staleVersion)
            {
                TryDelete(file);
            }
        }
    }

    public static async Task WriteAtomicallyAsync(string cacheFile, string tmpFile, byte[] bytes, CancellationToken cancellationToken)
    {
        await File.WriteAllBytesAsync(tmpFile, bytes, cancellationToken).ConfigureAwait(false);
        UnixFilePerms.File600(tmpFile);
        File.Move(tmpFile, cacheFile, overwrite: true);
        UnixFilePerms.File600(cacheFile);
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch
        {
            // кэш
        }
    }
}
