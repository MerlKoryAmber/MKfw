using System.Text.RegularExpressions;

namespace MkFw.Tests;

/// <summary>
/// Регресс класса ошибок Blazor: Actor="_actor" передаёт литерал «_actor» вместо значения поля.
/// Строковый [Parameter] с значением, начинающимся с _, без @ — ошибка.
/// </summary>
public sealed class RazorParameterBindingTests
{
    // PascalCaseAttribute="_privateField" без @ (не @ref / @bind)
    private static readonly Regex LiteralUnderscoreBind = new(
        @"(?<![@\w])([A-Z][A-Za-z0-9]*)=""(_[A-Za-z][^""]*)""",
        RegexOptions.Compiled);

    [Fact]
    public void HostDetail_Actor_bound_with_at_expression()
    {
        var hosts = FindComponentsFile("Hosts.razor");
        var text = File.ReadAllText(hosts);
        Assert.DoesNotContain("Actor=\"_", text, StringComparison.Ordinal);
        Assert.Contains("Actor=\"@_actor\"", text, StringComparison.Ordinal);
    }

    [Fact]
    public void All_razor_string_parameters_not_bound_as_underscore_literals()
    {
        var root = FindComponentsRoot();
        var offenders = new List<string>();
        foreach (var file in Directory.EnumerateFiles(root, "*.razor", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            foreach (Match m in LiteralUnderscoreBind.Matches(text))
            {
                offenders.Add($"{Path.GetRelativePath(root, file)}: {m.Value}");
            }
        }

        Assert.True(
            offenders.Count == 0,
            "Строковый параметр передан литералом с '_': " + string.Join("; ", offenders));
    }

    private static string FindComponentsRoot()
    {
        var dir = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "MkFw.Server", "Components"));
        Assert.True(Directory.Exists(dir), "не найден Components: " + dir);
        return dir;
    }

    private static string FindComponentsFile(string name)
    {
        var path = Path.Combine(FindComponentsRoot(), "Pages", name);
        Assert.True(File.Exists(path), path);
        return path;
    }
}
