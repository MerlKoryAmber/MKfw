using MkFw.Server.Agents.Apply;

namespace MkFw.Server.Components.Pages;

/// <summary>Узел, выбранный на карте (JSON из map.js).</summary>
public sealed class MapSideNode
{
    public string Id { get; set; } = "";
    public string Kind { get; set; } = "";
    public string Label { get; set; } = "";
    public Guid? HostId { get; set; }
    public Guid? GroupId { get; set; }
    public string? Os { get; set; }
    public string? ModeRu { get; set; }
    public string? GroupName { get; set; }
    public bool MonitorOnly { get; set; }
    public bool NowUnavailable { get; set; }
    public List<MapInternetMember>? InternetMembers { get; set; }
    public List<MapAmbiguousHost>? AmbiguousHosts { get; set; }
}

/// <summary>Ребро, выбранное на карте (JSON из map.js).</summary>
public sealed class MapSideEdge
{
    public string Id { get; set; } = "";
    public string? Label { get; set; }
    public string? Direction { get; set; }
    public bool Closing { get; set; }
    public List<MapEdgePortDto> Ports { get; set; } = [];
}

public static class MapFormat
{
    public static string Msk(DateTimeOffset utc) =>
        utc.ToOffset(TimeSpan.FromHours(3)).ToString("dd.MM.yyyy HH:mm") + " МСК";
}

/// <summary>Строка таблицы «связи хоста по портам».</summary>
public sealed record MapHostConnRow(
    string DirectionRu,
    string Peer,
    MapEdgePortDto Port);
