using System.Globalization;
using System.Text.RegularExpressions;

namespace MkFw.Contracts.Apply;

/// <summary>Строка портов: «22», «22,80», «8000-8100», «22,80,8000-8100».</summary>
public static partial class PortList
{
    public static bool TryParse(string? raw, out IReadOnlyList<string> parts, out string? errorRu)
    {
        parts = [];
        errorRu = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            parts = [];
            return true;
        }

        var list = new List<string>();
        foreach (var token in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (RangeRegex().IsMatch(token))
            {
                var dash = token.IndexOf('-');
                var a = int.Parse(token[..dash], CultureInfo.InvariantCulture);
                var b = int.Parse(token[(dash + 1)..], CultureInfo.InvariantCulture);
                if (a is < 1 or > 65535 || b is < 1 or > 65535 || a > b)
                {
                    errorRu = $"Некорректный диапазон портов: «{token}».";
                    return false;
                }

                list.Add($"{a}-{b}");
                continue;
            }

            if (SingleRegex().IsMatch(token)
                && int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var p)
                && p is >= 1 and <= 65535)
            {
                list.Add(p.ToString(CultureInfo.InvariantCulture));
                continue;
            }

            errorRu = $"Некорректный порт или диапазон: «{token}». Формат: 22,80,8000-8100.";
            return false;
        }

        parts = list;
        return true;
    }

    public static void ValidateOrThrow(string? raw, string fieldRu)
    {
        if (!TryParse(raw, out _, out var err))
        {
            throw new ArgumentOutOfRangeException(null, $"{fieldRu}: {err}");
        }
    }

    [GeneratedRegex(@"^\d{1,5}-\d{1,5}$")]
    private static partial Regex RangeRegex();

    [GeneratedRegex(@"^\d{1,5}$")]
    private static partial Regex SingleRegex();
}
