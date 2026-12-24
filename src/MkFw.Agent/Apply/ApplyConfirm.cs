using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>Подтверждение после применения: сервер ответил по новому соединению.</summary>
internal static class ApplyConfirm
{
    public static async Task<bool> TryAsync(Func<HttpClient> createClient, DesiredStateDto desired, CancellationToken ct)
    {
        try
        {
            using var http = createClient();
            using var response = await AgentJson.PostApiAsync(
                    http,
                    "api/agent/confirm",
                    new ConfirmRequest { Version = desired.Version, Hash = desired.Hash },
                    ct)
                .ConfigureAwait(false);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }
}