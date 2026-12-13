using System.Text.Json;
using Microsoft.JSInterop;
using MkFw.Server.Agents.Apply;

namespace MkFw.Server.Components.Pages;

/// <summary>Обработчики событий карты из JS (вынесено из MapPage — §23).</summary>
public sealed class MapPageJsBridge
{
    private readonly MapSelectionState _selection;
    private readonly Func<MapSideNode?, MapSideEdge?, bool> _sideOpen;
    private readonly Func<Task> _stateChanged;
    private readonly Func<IJSObjectReference?> _module;
    private readonly Action<bool> _setHelp;
    private readonly Func<ConnectionMapGraph?, MapSideNode, MapSideNode> _enrichNode;

    public MapPageJsBridge(
        MapSelectionState selection,
        Func<MapSideNode?, MapSideEdge?, bool> sideOpen,
        Func<Task> stateChanged,
        Func<IJSObjectReference?> module,
        Action<bool> setHelp,
        Func<ConnectionMapGraph?, MapSideNode, MapSideNode> enrichNode)
    {
        _selection = selection;
        _sideOpen = sideOpen;
        _stateChanged = stateChanged;
        _module = module;
        _setHelp = setHelp;
        _enrichNode = enrichNode;
    }

    public MapSideNode? SideHost { get; private set; }
    public MapSideEdge? SideEdge { get; private set; }

    public void SetSide(MapSideNode? host, MapSideEdge? edge)
    {
        SideHost = host;
        SideEdge = edge;
    }

    public Task OnNodeClick(string json, ConnectionMapGraph? graph)
    {
        var n = JsonSerializer.Deserialize<MapSideNode>(json, MapPageJson.Options);
        if (n is not null && graph is not null)
        {
            n = _enrichNode(graph, n);
        }

        SideHost = n;
        SideEdge = null;
        _setHelp(false);
        return NotifySideOpenedAsync();
    }

    public Task OnEdgeClick(string json)
    {
        SideEdge = JsonSerializer.Deserialize<MapSideEdge>(json, MapPageJson.Options);
        SideHost = null;
        _setHelp(false);
        return NotifySideOpenedAsync();
    }

    public Task OnBackgroundClick()
    {
        var hadSide = _sideOpen(SideHost, SideEdge);
        SideHost = null;
        SideEdge = null;
        _setHelp(false);
        return FinishDismissAsync(hadSide);
    }

    public Task OnEscape()
    {
        var hadSide = _sideOpen(SideHost, SideEdge);
        SideHost = null;
        SideEdge = null;
        _setHelp(false);
        return FinishDismissAsync(hadSide);
    }

    public Task OnSelectionChanged(string json)
    {
        var edges = JsonSerializer.Deserialize<List<MapSideEdge>>(json, MapPageJson.Options) ?? [];
        _selection.SyncFromEdges(edges);
        return _stateChanged();
    }

    private async Task NotifySideOpenedAsync()
    {
        await _stateChanged();
        var mod = _module();
        if (mod is not null)
        {
            await mod.InvokeVoidAsync("resize");
        }
    }

    private async Task FinishDismissAsync(bool hadSide)
    {
        await _stateChanged();
        if (!hadSide)
        {
            return;
        }

        var mod = _module();
        if (mod is not null)
        {
            await mod.InvokeVoidAsync("fit");
        }
    }
}

internal static class MapPageJson
{
    internal static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };
}