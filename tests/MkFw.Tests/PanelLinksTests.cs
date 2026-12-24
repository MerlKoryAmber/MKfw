using System.Text.RegularExpressions;

namespace MkFw.Tests;

/// <summary>Решение владельца 24.12.2026: в списках щёлкается вся строка, цветных ссылок в панели нет.</summary>
public class PanelLinksTests
{
    private static readonly string Server = FindServer();

    private static string FindServer()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "MkFw.sln")))
        {
            dir = Path.GetDirectoryName(dir);
        }

        return Path.Combine(dir ?? throw new InvalidOperationException("MkFw.sln не найден"), "src", "MkFw.Server");
    }

    private static IEnumerable<(string File, string Text)> Razor() =>
        Directory.GetFiles(Path.Combine(Server, "Components"), "*.razor", SearchOption.AllDirectories)
            .Select(f => (Path.GetFileName(f), File.ReadAllText(f)));

    [Fact]
    public void Ссылка_в_ячейке_таблицы_только_row_open_или_кнопка()
    {
        var bad = new List<string>();
        foreach (var (file, text) in Razor())
        {
            foreach (Match td in Regex.Matches(text, @"<td\b.*?</td>", RegexOptions.Singleline))
            {
                bad.AddRange(Regex.Matches(td.Value, @"<(a|NavLink)\s[^>]*")
                    .Where(a => !Regex.IsMatch(a.Value, "class=\"(row-open|btn btn-(primary|secondary|danger)[^\"]*)\""))
                    .Select(a => file + ": " + a.Value));
            }
        }

        Assert.Empty(bad);
    }

    [Fact]
    public void В_каждой_строке_row_link_ровно_один_row_open_и_нет_своего_onclick()
    {
        var bad = new List<string>();
        var rows = 0;
        foreach (var (file, text) in Razor())
        {
            var inRows = 0;
            foreach (Match tr in Regex.Matches(text, @"<tr\b.*?</tr>", RegexOptions.Singleline))
            {
                var head = tr.Value.Split('\n')[0];
                if (!head.Contains("row-link", StringComparison.Ordinal))
                {
                    continue;
                }

                rows++;
                var open = Regex.Matches(tr.Value, "class=\"row-open\"").Count;
                inRows += open;
                if (open != 1 || head.Contains("@onclick", StringComparison.Ordinal))
                {
                    bad.Add($"{file}: row-open {open}: {head.Trim()}");
                }
            }

            if (Regex.Matches(text, "class=\"row-open\"").Count != inRows)
            {
                bad.Add(file + ": row-open вне строки row-link");
            }
        }

        Assert.Empty(bad);
        Assert.True(rows >= 8, "строк row-link найдено: " + rows);
    }

    [Fact]
    public void Стили_ссылок_без_акцентного_цвета()
    {
        var css = Regex.Replace(File.ReadAllText(Path.Combine(Server, "wwwroot", "css", "mk.css")), @"/\*.*?\*/", "", RegexOptions.Singleline);
        var link = new Regex(@"(^|[\s,])a(?![\w-])|\.(btn-link|topbar-link|row-open)\b");
        var rules = Regex.Matches(css, @"([^{}]+)\{([^{}]*)\}").Where(r => link.IsMatch(r.Groups[1].Value)).ToList();

        Assert.Contains(rules, r => r.Groups[1].Value.Trim() == "a");
        Assert.DoesNotContain(rules, r => Regex.IsMatch(r.Groups[2].Value, @"(^|[;\s])color:\s*(var\(--(ir-)?accent|#|rgb|gold|yellow)"));
    }
}