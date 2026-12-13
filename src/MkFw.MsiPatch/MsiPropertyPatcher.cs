using System.Text;
using WixToolset.Dtf.WindowsInstaller;

namespace MkFw.MsiPatch;

/// <summary>
/// Вшивает свойства SERVER, CA_FINGERPRINT, TOKEN в шаблон MSI (WiX).
/// Dtf.WindowsInstaller читает OLE через OpenMcdf — работает на linux-x64.
/// </summary>
public static class MsiPropertyPatcher
{
    public static void Patch(Stream templateMsi, Stream outputMsi, IReadOnlyDictionary<string, string> properties)
    {
        ArgumentNullException.ThrowIfNull(templateMsi);
        ArgumentNullException.ThrowIfNull(outputMsi);
        ArgumentNullException.ThrowIfNull(properties);

        if (properties.Count == 0)
        {
            throw new ArgumentException("Нужно хотя бы одно свойство.");
        }

        foreach (var key in properties.Keys)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                throw new ArgumentException("Пустое имя свойства MSI.");
            }
        }

        var work = Path.Combine(Path.GetTempPath(), "mkfw-msi-" + Guid.NewGuid().ToString("N") + ".msi");
        try
        {
            templateMsi.Position = 0;
            using (var fs = File.Create(work))
            {
                templateMsi.CopyTo(fs);
            }

            using (var db = new Database(work, DatabaseOpenMode.Transact))
            {
                foreach (var (name, value) in properties)
                {
                    SetOrAddProperty(db, name, value ?? string.Empty);
                }

                db.Commit();
            }

            using var patched = File.OpenRead(work);
            patched.CopyTo(outputMsi);
            outputMsi.Position = 0;
        }
        finally
        {
            TryDelete(work);
        }
    }

    public static IReadOnlyDictionary<string, string> ReadProperties(Stream msi, IEnumerable<string> propertyNames)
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

            return ReadPropertiesFromFile(work, propertyNames);
        }
        finally
        {
            TryDelete(work);
        }
    }

    public static IReadOnlyDictionary<string, string> ReadPropertiesFromFile(string msiPath, IEnumerable<string> propertyNames)
    {
        var names = propertyNames.ToList();
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var db = new Database(msiPath, DatabaseOpenMode.ReadOnly);
        foreach (var name in names)
        {
            if (TryGetProperty(db, name, out var value))
            {
                result[name] = value;
            }
        }

        return result;
    }

    private static void SetOrAddProperty(Database db, string name, string value)
    {
        if (TryGetProperty(db, name, out _))
        {
            using var view = db.OpenView("UPDATE `Property` SET `Value` = ? WHERE `Property` = ?");
            view.Execute(new Record(value, name));
            return;
        }

        using var insert = db.OpenView("INSERT INTO `Property` (`Property`, `Value`) VALUES (?, ?)");
        insert.Execute(new Record(name, value));
    }

    private static bool TryGetProperty(Database db, string name, out string value)
    {
        using var view = db.OpenView("SELECT `Value` FROM `Property` WHERE `Property` = ?");
        view.Execute(new Record(name));
        using var rec = view.Fetch();
        if (rec is null)
        {
            value = string.Empty;
            return false;
        }

        value = rec.GetString(1) ?? string.Empty;
        return true;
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
            // temp — не критично
        }
    }

    /// <summary>Безопасное имя файла из названия токена.</summary>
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
}