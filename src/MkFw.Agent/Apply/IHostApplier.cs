using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>Применение на хосте (Linux nft / Windows Firewall).</summary>
public interface IHostApplier
{
    ApplyOutcome? RecoverIncompleteTransaction();

    ApplyOutcome ClearAll();

    Task<ApplyOutcome> ApplyAsync(
        DesiredStateDto desired,
        string mode,
        string serverUrl,
        string dataDir,
        Func<HttpClient> createConfirmClient,
        CancellationToken ct = default);
}
