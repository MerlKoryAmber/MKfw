using System.Text;
using MkFw.Contracts.Agent;

namespace MkFw.MsiPatch;

/// <summary>
/// Вшивает SERVER / CA_FINGERPRINT / TOKEN в шаблон MSI через строковый пул (OpenMcdf). Без msi.dll.
/// </summary>
public static class MsiPropertyPatcher
{
    public static void Patch(
        Stream templateMsi,
        Stream outputMsi,
        IReadOnlyDictionary<string, string> properties,
        string? workDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(templateMsi);
        ArgumentNullException.ThrowIfNull(outputMsi);
        ArgumentNullException.ThrowIfNull(properties);

        var server = Require(properties, "SERVER");
        var fp = Require(properties, "CA_FINGERPRINT");
        var token = Require(properties, "TOKEN");

        var dir = string.IsNullOrWhiteSpace(workDirectory) ? Path.GetTempPath() : workDirectory;
        Directory.CreateDirectory(dir);
        var work = Path.Combine(dir, "mkfw-msi-" + Guid.NewGuid().ToString("N") + ".msi");
        try
        {
            templateMsi.Position = 0;
            using (var fs = File.Create(work))
            {
                templateMsi.CopyTo(fs);
            }

            var version = RequireOptional(properties, "VERSION") ?? "0";
            var productCode = MsiInstallerCodes.ProductCode(token, server, fp, version);
            var packageCode = MsiInstallerCodes.PackageCode(token, server, fp, version);
            MsiOle.UpdateStringStreams(work, (pool, data) =>
            {
                var map = MsiStringPool.PlaceholderMap(server, fp, token);
                var replaced = MsiStringPool.ReplaceExact(pool, data, map, out _);
                return MsiStringPool.ReplaceIfPresent(
                    replaced.Pool,
                    replaced.Data,
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        [MsiInstallerCodes.ProductCodePlaceholder] = MsiInstallerCodes.Format(productCode),
                        [MsiInstallerCodes.ProductCodePlaceholder.Trim('{', '}')] =
                            productCode.ToString("D").ToUpperInvariant(),
                    });
            });
            MsiSummaryInfo.SetPackageCode(work, packageCode);

            using var patched = File.OpenRead(work);
            patched.CopyTo(outputMsi);
            if (outputMsi.CanSeek)
            {
                outputMsi.Position = 0;
            }
        }
        finally
        {
            TryDelete(work);
        }
    }

    public static IReadOnlyList<string> ReadAllStrings(Stream msi)
    {
        ArgumentNullException.ThrowIfNull(msi);
        var work = Path.Combine(Path.GetTempPath(), "mkfw-msi-read-" + Guid.NewGuid().ToString("N") + ".msi");
        try
        {
            msi.Position = 0;
            using (var fs = File.Create(work))
            {
                msi.CopyTo(fs);
            }

            var (pool, data) = MsiOle.ReadStringStreams(work);
            return MsiStringPool.ReadStrings(pool, data, out _);
        }
        finally
        {
            TryDelete(work);
        }
    }

    public static Dictionary<string, byte[]> ReadLogicalStreams(Stream msi)
    {
        ArgumentNullException.ThrowIfNull(msi);
        var work = Path.Combine(Path.GetTempPath(), "mkfw-msi-list-" + Guid.NewGuid().ToString("N") + ".msi");
        try
        {
            msi.Position = 0;
            using (var fs = File.Create(work))
            {
                msi.CopyTo(fs);
            }

            return MsiOle.ReadLogicalStreams(work);
        }
        finally
        {
            TryDelete(work);
        }
    }

    public static string SanitizeTokenSlug(string tokenName, int maxLen = 40)
    {
        if (string.IsNullOrWhiteSpace(tokenName))
        {
            return "token";
        }

        var sb = new StringBuilder();
        foreach (var ch in tokenName.Trim())
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_')
            {
                sb.Append(ch);
            }
            else if (ch is ' ' or '.')
            {
                sb.Append('-');
            }
        }

        var slug = sb.ToString().Trim('-');
        if (slug.Length == 0)
        {
            slug = "token";
        }

        if (slug.Length > maxLen)
        {
            slug = slug[..maxLen].TrimEnd('-');
        }

        return slug;
    }

    private static string? RequireOptional(IReadOnlyDictionary<string, string> properties, string name)
    {
        foreach (var (key, value) in properties)
        {
            if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase))
            {
                return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
            }
        }

        return null;
    }

    private static string Require(IReadOnlyDictionary<string, string> properties, string name)
    {
        foreach (var (key, value) in properties)
        {
            if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase))
            {
                return value ?? string.Empty;
            }
        }

        throw new ArgumentException($"Нет свойства MSI {name}.");
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // temp
        }
    }
}
