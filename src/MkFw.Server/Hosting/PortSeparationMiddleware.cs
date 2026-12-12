using Microsoft.Extensions.Options;
using MkFw.Server.Configuration;

namespace MkFw.Server.Hosting;

/// <summary>
/// Панель и статика — только PanelPort; /api/agent — только AgentPort; /health — на обоих.
/// На TestServer (LocalPort не совпадает с конфигом) фильтр не применяется.
/// </summary>
public sealed class PortSeparationMiddleware(
    RequestDelegate next,
    IOptions<MkFwOptions> options)
{
    private readonly int _panelPort = options.Value.PanelPort;
    private readonly int _agentPort = options.Value.AgentPort;

    public async Task InvokeAsync(HttpContext context)
    {
        var localPort = context.Connection.LocalPort;
        if (localPort != _panelPort && localPort != _agentPort)
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        var path = context.Request.Path;
        if (path.StartsWithSegments("/health"))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (localPort == _agentPort)
        {
            if (!path.StartsWithSegments("/api/agent"))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
        }
        else if (path.StartsWithSegments("/api/agent"))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        await next(context).ConfigureAwait(false);
    }
}
