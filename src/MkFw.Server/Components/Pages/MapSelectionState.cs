using MkFw.Server.Agents.Apply;

namespace MkFw.Server.Components.Pages;

/// <summary>Синхронизация выделения связей на карте и набора портов для черновиков.</summary>
public sealed class MapSelectionState
{
    private readonly HashSet<string> _portKeys = new(StringComparer.Ordinal);

    public IReadOnlyList<MapSideEdge> Edges { get; private set; } = [];

    public IReadOnlySet<string> PortKeys => _portKeys;

    public int EdgeCount => Edges.Count;

    public int PortCount => _portKeys.Count;

    public void SyncFromEdges(IEnumerable<MapSideEdge>? edges)
    {
        Edges = edges?.ToList() ?? [];
        _portKeys.Clear();
        foreach (var key in InboundPortKeys(Edges))
        {
            _portKeys.Add(key);
        }
    }

    public void Clear()
    {
        Edges = [];
        _portKeys.Clear();
    }

    public void TogglePort(string key, bool on)
    {
        if (on)
        {
            _portKeys.Add(key);
        }
        else
        {
            _portKeys.Remove(key);
        }
    }

    public static IEnumerable<string> InboundPortKeys(IEnumerable<MapSideEdge> edges) =>
        edges.SelectMany(e => e.Ports ?? []).Where(p => !p.IsOutbound).Select(p => p.Key);
}