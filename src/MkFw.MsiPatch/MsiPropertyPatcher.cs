using System.Text;
using MkFw.Contracts.Agent;

namespace MkFw.MsiPatch;

/// <summary>
/// Вшивает SERVER / CA_FINGERPRINT / TOKEN в шаблон MSI через строковый пул (OpenMcdf). Без msi.dll.
/// </summary>
public static class MsiPropertyPatcher
{
    public static void Patch(Stream templateMsi, Stream outputMsi, IReadOnlyDictionary<string, string> properties)
    {
        ArgumentNullException.ThrowIfNull(templateMsi);
        ArgumentNullException.ThrowIfNull(outputMsi);
        ArgumentNullException.ThrowIfNull(properties);

        var server = Require(properties, "SERVER");
        var fp = Require(properties, "CA_FINGERPRINT");
        var token = Require(properties, "TOKEN");

        var work = Path.Combine(Path.GetTempPath(), "mkfw-msi-" + Guid.NewGuid().ToString("N") + ".msi");
        try
        {
            templateMsi.Position = 0;
            using (var fs = File.Create(work))
            {
                templateMsi.CopyTo(fs);
            }

            MsiOle.UpdateStringStreams(work, (pool, data) =>
            {
                var map = MsiStringPool.PlaceholderMap(server, fp, token);
                return MsiStringPool.ReplaceExact(pool, data, map, out _);
            });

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

    /// <summary>Пишет минимальный OLE с пулом строк (фикстура тестов, не полный MSI).</summary>
    public static void WritePlaceholderFixture(string path)
    {
        var strings = new[]
        {
            "KEEP_THIS_STRING",
            MsiEnrollPlaceholders.Server,
            "ANOTHER_KEEP",
            MsiEnrollPlaceholders.CaFingerprint,
            MsiEnrollPlaceholders.Token,
            "Property",
            "SERVER",
            "CA_FINGERPRINT",
            "TOKEN",
        };
        var (pool, data) = MsiStringPool.CreateNew(strings, codepage: 65001);
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        if (File.Exists(path))
        {
            File.Delete(path);
        }

        MsiOle.WriteStringStreams(path, pool, data);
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
