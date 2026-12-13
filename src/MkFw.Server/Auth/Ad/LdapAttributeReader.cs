using System.DirectoryServices.Protocols;
using System.Text;

namespace MkFw.Server.Auth.Ad;

/// <summary>
/// Разбор DirectoryAttribute: objectSid/tokenGroups/objectGUID — только через byte[].
/// </summary>
public static class LdapAttributeReader
{
    public static IReadOnlyList<string> ReadValues(DirectoryAttribute attr)
    {
        ArgumentNullException.ThrowIfNull(attr);
        var values = new List<string>();

        if (AdLoginRules.IsSidAttribute(attr.Name))
        {
            foreach (var obj in attr.GetValues(typeof(byte[])))
            {
                if (obj is byte[] bytes)
                {
                    values.Add(FormatBinary(attr.Name, bytes));
                }
            }

            return values;
        }

        for (var i = 0; i < attr.Count; i++)
        {
            values.Add(FormatValue(attr[i]));
        }

        return values;
    }

    /// <summary>
    /// SID из сырых значений (как object[] после GetValues(byte[])).
    /// Строки не принимаем — UTF-8 «разбор» бинарного SID даёт мусор.
    /// </summary>
    public static IReadOnlyList<string> ReadSidValuesFromRaw(IEnumerable<object?> rawValues)
    {
        ArgumentNullException.ThrowIfNull(rawValues);
        var values = new List<string>();
        foreach (var obj in rawValues)
        {
            if (obj is byte[] bytes)
            {
                var sid = FormatBinary("objectSid", bytes);
                if (!string.IsNullOrWhiteSpace(sid))
                {
                    values.Add(sid);
                }
            }
        }

        return values;
    }

    /// <summary>
    /// Старый путь индексатора: string s => s / UTF-8 GetString — для теста, что это не SID.
    /// </summary>
    public static IReadOnlyList<string> DecodeAsIndexerStrings(IEnumerable<object?> rawValues)
    {
        ArgumentNullException.ThrowIfNull(rawValues);
        return rawValues.Select(FormatValue).ToList();
    }

    internal static string FormatBinary(string attrName, byte[] bytes)
    {
        if (attrName.Equals("objectGUID", StringComparison.OrdinalIgnoreCase) && bytes.Length == 16)
        {
            return new Guid(bytes).ToString();
        }

        return AdLoginRules.SidFromBytes(bytes) ?? Convert.ToBase64String(bytes);
    }

    private static string FormatValue(object? v) => v switch
    {
        string s => s,
        byte[] bytes => Encoding.UTF8.GetString(bytes),
        _ => v?.ToString() ?? string.Empty,
    };
}
