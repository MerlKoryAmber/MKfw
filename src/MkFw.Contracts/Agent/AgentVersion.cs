using System.Text.RegularExpressions;

namespace MkFw.Contracts.Agent;

/// <summary>Строгая проверка и сравнение версий агента x.y.z.</summary>
public static partial class AgentVersion
{
    public static readonly Regex StrictPattern = StrictRegex();

    public static bool IsValid(string? version) =>
        !string.IsNullOrWhiteSpace(version) && StrictPattern.IsMatch(version.Trim());

    public static bool TryParse(string? version, out Version parsed)
    {
        parsed = new Version(0, 0, 0);
        if (!IsValid(version))
        {
            return false;
        }

        parsed = Version.Parse(version!.Trim());
        return true;
    }

    /// <summary>Сравнение semver x.y.z (не строк). Невалидные — меньше любых валидных.</summary>
    public static int Compare(string? a, string? b)
    {
        var okA = TryParse(a, out var va);
        var okB = TryParse(b, out var vb);
        if (!okA && !okB)
        {
            return 0;
        }

        if (!okA)
        {
            return -1;
        }

        if (!okB)
        {
            return 1;
        }

        return va.CompareTo(vb);
    }

    public static bool IsLessThan(string? a, string? b) => Compare(a, b) < 0;

    public static bool IsPackageFormat(string? format) =>
        format is "msi" or "rpm" or "deb";

    [GeneratedRegex(@"^\d+\.\d+\.\d+$", RegexOptions.CultureInvariant)]
    private static partial Regex StrictRegex();
}
