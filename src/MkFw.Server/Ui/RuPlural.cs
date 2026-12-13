namespace MkFw.Server.Ui;

/// <summary>Склонение числительных по-русски (1 / 2–4 / 5+).</summary>
public static class RuPlural
{
    public static string Form(int n, string one, string few, string many)
    {
        var abs = Math.Abs(n);
        var n100 = abs % 100;
        if (n100 is >= 11 and <= 14)
        {
            return many;
        }

        return (abs % 10) switch
        {
            1 => one,
            2 or 3 or 4 => few,
            _ => many,
        };
    }

    public static string Format(int n, string one, string few, string many) =>
        $"{n} {Form(n, one, few, many)}";

    public static string Rules(int n) => Format(n, "правило", "правила", "правил");

    public static string Hosts(int n) => Format(n, "хост", "хоста", "хостов");

    public static string PlusRules(int n) => $"+{Rules(n)}";

    public static string ApplyOnHosts(int n) => $"Применить на {Hosts(n)}";

    public static string RollOutOnHosts(int n) => $"Выкатить на {Hosts(n)}…";

    public static string Batches(int n) => Format(n, "порция", "порции", "порций");
}
