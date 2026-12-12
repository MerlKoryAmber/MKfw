using System.Globalization;
using System.Text;

namespace MkFw.Contracts.Apply;

/// <summary>Множество портов 1…65535: дополнение и сериализация диапазонами.</summary>
public sealed class PortSet
{
    private readonly SortedSet<int> _ports = [];

    public int Count => _ports.Count;

    public static PortSet All()
    {
        var s = new PortSet();
        for (var p = 1; p <= 65535; p++)
        {
            s._ports.Add(p);
        }

        return s;
    }

    public static PortSet FromTokens(IEnumerable<string?> tokens)
    {
        var s = new PortSet();
        foreach (var token in tokens)
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                continue;
            }

            if (token.Contains('-', StringComparison.Ordinal))
            {
                var dash = token.IndexOf('-');
                if (!int.TryParse(token[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out var a)
                    || !int.TryParse(token[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var b)
                    || a < 1 || b > 65535 || a > b)
                {
                    continue;
                }

                for (var p = a; p <= b; p++)
                {
                    s._ports.Add(p);
                }
            }
            else if (int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var single)
                     && single is >= 1 and <= 65535)
            {
                s._ports.Add(single);
            }
        }

        return s;
    }

    public void Add(int port)
    {
        if (port is >= 1 and <= 65535)
        {
            _ports.Add(port);
        }
    }

    public void UnionWith(PortSet other)
    {
        foreach (var p in other._ports)
        {
            _ports.Add(p);
        }
    }

    public void ExceptWith(PortSet other)
    {
        foreach (var p in other._ports)
        {
            _ports.Remove(p);
        }
    }

    public PortSet Clone()
    {
        var c = new PortSet();
        foreach (var p in _ports)
        {
            c._ports.Add(p);
        }

        return c;
    }

    public bool Contains(int port) => _ports.Contains(port);

    /// <summary>Формат Windows LocalPorts: «1-21,23-3388,…».</summary>
    public string ToRangesString()
    {
        if (_ports.Count == 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        int? start = null;
        int? prev = null;
        foreach (var p in _ports)
        {
            if (start is null)
            {
                start = p;
                prev = p;
                continue;
            }

            if (p == prev! + 1)
            {
                prev = p;
                continue;
            }

            AppendRange(sb, start.Value, prev!.Value);
            start = p;
            prev = p;
        }

        if (start is not null && prev is not null)
        {
            AppendRange(sb, start.Value, prev.Value);
        }

        return sb.ToString();
    }

    private static void AppendRange(StringBuilder sb, int a, int b)
    {
        if (sb.Length > 0)
        {
            sb.Append(',');
        }

        if (a == b)
        {
            sb.Append(a.ToString(CultureInfo.InvariantCulture));
        }
        else
        {
            sb.Append(a.ToString(CultureInfo.InvariantCulture));
            sb.Append('-');
            sb.Append(b.ToString(CultureInfo.InvariantCulture));
        }
    }
}
