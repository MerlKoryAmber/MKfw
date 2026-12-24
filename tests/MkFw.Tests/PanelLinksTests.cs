using System.Text.RegularExpressions;

namespace MkFw.Tests;

public class PanelLinksTests
{
    /// <summary>Решение владельца 24.12.2026: в списках щёлкается вся строка, цветных ссылок нет.</summary>
    [Fact]
    public void Ссылка_в_ячейке_таблицы_только_row_open_или_кнопка()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "MkFw.sln")))
        {
            dir = Path.GetDirectoryName(dir);
        }

        Assert.NotNull(dir);
        var files = Directory.GetFiles(Path.Combine(dir, "src", "MkFw.Server", "Components"), "*.razor", SearchOption.AllDirectories);
        Assert.NotEmpty(files);
        var bad = new List<string>();
        var rows = 0;
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            foreach (Match td in Regex.Matches(text, @"<td\b.*?</td>", RegexOptions.Singleline))
            {
                foreach (Match a in Regex.Matches(td.Value, @"<a\s[^>]*"))
                {
                    if (a.Value.Contains("class=\"row-open\"", StringComparison.Ordinal))
                    {
                        rows++;
                    }
                    else if (!a.Value.Contains("class=\"btn ", StringComparison.Ordinal))
                    {
                        bad.Add(Path.GetFileName(file) + ": " + a.Value);
                    }
                }
            }
        }

        Assert.Empty(bad);
        Assert.True(rows >= 4, "строк-ссылок найдено: " + rows);
    }
}