namespace MkFw.Server.Agents.Apply;

/// <summary>Состояние порта/ребра на карте (русские подписи — в UI).</summary>
public enum MapLinkState
{
    AsIs = 0,
    Allowed = 1,
    Denied = 2,
}

public sealed class ConnectionMapQuery
{
    public SummaryPeriod Period { get; init; } = SummaryPeriod.Days7;

    public Guid? GroupId { get; init; }

    public Guid? HostId { get; init; }

    public int? Port { get; init; }

    public string? HostSearch { get; init; }

    /// <summary>Свернуть хосты в группы (или авто по порогу).</summary>
    public bool? CollapseGroups { get; init; }

    /// <summary>Группа, которую развернуть при общей свёртке.</summary>
    public Guid? ExpandGroupId { get; init; }

    /// <summary>Только рёбра, где «закроется».</summary>
    public bool OnlyClosing { get; init; }
}

public sealed class ConnectionMapGraph
{
    public required IReadOnlyList<MapNodeDto> Nodes { get; init; }

    public required IReadOnlyList<MapEdgeDto> Edges { get; init; }

    public required SummaryPeriod Period { get; init; }

    public required DateTimeOffset FromUtc { get; init; }

    public bool CollapseApplied { get; init; }

    public int CollapseThreshold { get; init; }

    public int MaxEdges { get; init; }

    public int TotalEdgesBeforeCap { get; init; }

    public bool EdgesTruncated { get; init; }

    /// <summary>Честная заглушка, если статистики нет.</summary>
    public string? EmptyReasonRu { get; init; }

    public bool CanCreateRules { get; init; }

    public string LayoutHint { get; init; } = "concentric";
}

public sealed class MapNodeDto
{
    public required string Id { get; init; }

    /// <summary>host | group | subnet | internet</summary>
    public required string Kind { get; init; }

    public required string Label { get; init; }

    public string? ParentId { get; init; }

    public Guid? HostId { get; init; }

    public Guid? GroupId { get; init; }

    public string? OsFamily { get; init; }

    public string? ModeRu { get; init; }

    public string? GroupName { get; init; }

    /// <summary>Для узла «Интернет» — свёрнутые подсети/адреса со счётчиками.</summary>
    public IReadOnlyList<MapInternetMember>? InternetMembers { get; init; }

    public int HostCount { get; init; }
}

public sealed class MapInternetMember
{
    public required string Display { get; init; }

    public long ConnCount { get; init; }
}

public sealed class MapEdgeDto
{
    public required string Id { get; init; }

    public required string Source { get; init; }

    public required string Target { get; init; }

    /// <summary>in | out</summary>
    public required string Direction { get; init; }

    public required string Label { get; init; }

    public long ConnCount { get; init; }

    public MapLinkState StateNow { get; init; }

    public MapLinkState StateWill { get; init; }

    public bool Closing { get; init; }

    public required IReadOnlyList<MapEdgePortDto> Ports { get; init; }
}

public sealed class MapEdgePortDto
{
    public required string Key { get; init; }

    public required string Protocol { get; init; }

    public int Port { get; init; }

    public string ProcessHint { get; init; } = "—";

    public long ConnCount { get; init; }

    public DateTimeOffset LastSeenUtc { get; init; }

    public MapLinkState StateNow { get; init; }

    public MapLinkState StateWill { get; init; }

    public bool Closing { get; init; }

    /// <summary>Хост-получатель (для черновика входящего).</summary>
    public Guid? RecipientHostId { get; init; }

    /// <summary>Источник для RemoteAddresses черновика.</summary>
    public string RemoteDisplay { get; init; } = "";

    public bool IsOutbound { get; init; }
}

public static class MapLinkStateExt
{
    public static MapLinkState FromCoverage(CoverageMark mark) => mark switch
    {
        CoverageMark.Covered => MapLinkState.Allowed,
        CoverageMark.WillClose => MapLinkState.Denied,
        _ => MapLinkState.AsIs,
    };

    public static string Css(this MapLinkState s) => s switch
    {
        MapLinkState.Allowed => "ok",
        MapLinkState.Denied => "deny",
        _ => "none",
    };

    public static string LabelRu(this MapLinkState s) => s switch
    {
        MapLinkState.Allowed => "разрешено",
        MapLinkState.Denied => "запрещено",
        _ => "как есть",
    };

    public static MapLinkState Worst(IEnumerable<MapLinkState> states)
    {
        var list = states.ToList();
        if (list.Any(s => s == MapLinkState.Denied))
        {
            return MapLinkState.Denied;
        }

        if (list.Any(s => s == MapLinkState.Allowed) && list.All(s => s is MapLinkState.Allowed or MapLinkState.AsIs))
        {
            // смешанное разрешено+как есть → как есть (нет единого «разрешено»)
            return list.All(s => s == MapLinkState.Allowed) ? MapLinkState.Allowed : MapLinkState.AsIs;
        }

        return MapLinkState.AsIs;
    }
}
