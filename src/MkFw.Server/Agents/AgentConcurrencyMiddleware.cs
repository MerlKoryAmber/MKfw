using MkFw.Server.Settings;

namespace MkFw.Server.Agents;

/// <summary>
/// Лимит одновременных запросов /api/agent/*. Стоит ПОСЛЕ AgentMtlsMiddleware (аудит 1b, H4):
/// агенты с действующим сертификатом считаются в общем счётчике, запросы без сертификата — в отдельном,
/// меньшем, чтобы анонимные клиенты не вытеснили опрос агентов.
/// </summary>
public sealed class AgentConcurrencyMiddleware(
    RequestDelegate next,
    AgentConcurrencyGate gate,
    AgentAnonymousGate anonymousGate,
    IServiceScopeFactory scopeFactory)
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (!context.Request.Path.StartsWithSegments("/api/agent"))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        int limit;
        await using (var scope = scopeFactory.CreateAsyncScope())
        {
            var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
            limit = await settings.GetIntAsync(SettingRegistry.AgentMaxConcurrentRequestsKey, context.RequestAborted)
                .ConfigureAwait(false);
        }

        var authenticated = context.Items.ContainsKey(PollService.HostIdItemKey);
        var useGate = authenticated ? gate : anonymousGate;
        var useLimit = authenticated ? limit : AgentAnonymousGate.LimitFor(limit);

        if (!useGate.TryEnter(useLimit))
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.Headers.RetryAfter = "5";
            await context.Response.WriteAsync("Слишком много одновременных запросов агентов.").ConfigureAwait(false);
            return;
        }

        try
        {
            await next(context).ConfigureAwait(false);
        }
        finally
        {
            useGate.Exit();
        }
    }
}