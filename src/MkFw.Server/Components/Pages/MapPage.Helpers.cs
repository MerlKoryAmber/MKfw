using Microsoft.AspNetCore.Components;
using MkFw.Server.Agents.Apply;

namespace MkFw.Server.Components.Pages;

public partial class MapPage
{
    private MapSideNode EnrichSideNode(ConnectionMapGraph? graph, MapSideNode n)
    {
        if (graph?.Nodes.FirstOrDefault(x => x.Id == n.Id) is { } gn)
        {
            n.MonitorOnly = gn.MonitorOnly;
            n.NowUnavailable = gn.NowUnavailable;
            n.AmbiguousHosts = gn.AmbiguousHosts?.ToList() ?? n.AmbiguousHosts;
            n.InternetMembers = gn.InternetMembers?.ToList() ?? n.InternetMembers;
            n.Label = gn.Label;
        }

        return n;
    }

    private string HostFilterLabel() =>
        _graph?.Nodes.FirstOrDefault(n => n.HostId == _filterHostId)?.Label ?? "выбранный";

    private void ResetHostFilter()
    {
        _filterHostId = null;
        Nav.NavigateTo(Nav.GetUriWithQueryParameter("host", (string?)null), replace: true);
    }
}