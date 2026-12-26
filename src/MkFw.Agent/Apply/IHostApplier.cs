using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>Применение на хосте (Linux nft / Windows WFP).</summary>
public interface IHostApplier
{
    ApplyOutcome? RecoverIncompleteTransaction();

    /// <summary>Сверка с подтверждённым набором, только чтение. null — идёт применение, сверять рано.</summary>
    DriftCheck? Check();

    /// <summary>
    /// Поставить подтверждённый набор заново. Не ставит набор, в котором нет доступа к серверу управления.
    /// null — набора нет.
    /// </summary>
    ApplyOutcome? RestoreConfirmed(ServerAccessGuard.ServerEndpoint server);

    /// <summary>Старт агента: подтверждённый набор встаёт всегда, настройка расхождений на это не влияет.</summary>
    void RestoreAtStartup();

    ApplyOutcome ClearAll();

    Task<ApplyOutcome> ApplyAsync(
        DesiredStateDto desired,
        string mode,
        string serverUrl,
        string dataDir,
        Func<HttpClient> createConfirmClient,
        CancellationToken ct = default);
}
