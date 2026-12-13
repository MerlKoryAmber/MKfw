namespace MkFw.Server.Audit;

/// <summary>Экранирование ячеек CSV журнала (разделитель «;», защита от CSV-инъекции).</summary>
public static class AuditCsv
{
    public static string Escape(string? value)
    {
        var v = value ?? string.Empty;
        if (v.Length > 0 && NeedsFormulaPrefix(v[0]))
        {
            v = "'" + v;
        }

        if (v.Contains('"') || v.Contains(';') || v.Contains('\n') || v.Contains('\r'))
        {
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }

        return v;
    }

    internal static bool NeedsFormulaPrefix(char c) =>
        c is '=' or '+' or '-' or '@' or '\t' or '\r';
}
