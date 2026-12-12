using System.Net.Http.Json;
using System.Text.Json;
using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>
/// Применение через таблицу <c>inet mkfw</c> (ADR-0005): nft -f → confirm → store.
/// </summary>
public sealed class NftApplier : IHostApplier
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private static readonly TimeSpan CmdTimeout = TimeSpan.FromSeconds(30);

    private readonly INftCmd _nft;
    private readonly AppliedRulesStore _store;
    private readonly LegacyFirewalldCleanup _legacy;
    private readonly ILogger? _logger;

    public NftApplier(
        INftCmd nft,
        AppliedRulesStore store,
        IFirewallCmd? firewallCmd = null,
        ILogger? logger = null)
    {
        _nft = nft;
        _store = store;
        _legacy = new LegacyFirewalldCleanup(firewallCmd ?? new ProcessFirewallCmd(), logger);
        _logger = logger;
    }

    /// <summary>Незавершённая транзакция при старте — откат к previous.</summary>
    public ApplyOutcome? RecoverIncompleteTransaction()
    {
        var tx = _store.LoadTransaction();
        if (tx is null)
        {
            return null;
        }

        var previous = tx.Previous ?? new AppliedRulesStore.Snapshot();
        try
        {
            if (!tx.Confirmed)
            {
                RestoreOrDelete(previous);
                _store.ClearTransaction();
                return new ApplyOutcome(
                    nameof(ApplyResultStatus.RolledBack),
                    "откат: перезапуск/перезагрузка",
                    tx.Version);
            }

            if (!string.IsNullOrWhiteSpace(tx.Pending?.NftRuleset))
            {
                ApplyScript(tx.Pending!.NftRuleset!);
                _store.Save(StripLegacy(tx.Pending));
            }

            _store.ClearTransaction();
            return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, tx.Version);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Откат nft после перезапуска агента");
            try { RestoreOrDelete(previous); } catch { /* */ }
            _store.ClearTransaction();
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                Truncate("nft: " + ex.Message, 500),
                tx.Version);
        }
    }

    /// <summary>
    /// Старт: восстановить подтверждённую таблицу (без разбора tx — его делает poll + apply-result).
    /// </summary>
    public void RestoreConfirmedAtStartup()
    {
        // незавершённая tx — не трогаем здесь (RecoverIncompleteTransaction в poll)
        if (_store.LoadTransaction() is not null)
        {
            return;
        }

        var (status, snap) = _store.TryLoad();
        if (status != AppliedRulesStore.LoadStatus.Ok)
        {
            return;
        }

        try
        {
            _legacy.CleanupIfNeeded(snap);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Уборка наследия firewalld при старте");
        }

        snap = StripLegacy(snap);

        if (!string.IsNullOrWhiteSpace(snap.NftRuleset) && snap.Version > 0)
        {
            try
            {
                ApplyScript(snap.NftRuleset);
                _store.Save(snap);
                _logger?.LogInformation(
                    "Таблица inet mkfw восстановлена из хранилища (v{Version})", snap.Version);
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Не удалось восстановить inet mkfw при старте");
            }

            return;
        }

        if (string.IsNullOrWhiteSpace(snap.NftRuleset) && snap.Version > 0)
        {
            // rich-only после уборки — пустое хранилище
            _store.Clear();
        }
    }

    /// <summary>Удалить таблицу mkfw, снять наследие, очистить хранилище.</summary>
    public ApplyOutcome ClearAll()
    {
        AppliedRulesStore.Snapshot previous;
        try
        {
            previous = _store.LoadOrThrow();
        }
        catch (InvalidOperationException)
        {
            previous = new AppliedRulesStore.Snapshot();
        }

        try
        {
            _legacy.CleanupIfNeeded(previous);
            var (code, _, stderr) = _nft.DeleteMkFwTable(CmdTimeout);
            if (code != 0)
            {
                return new ApplyOutcome(
                    nameof(ApplyResultStatus.Rejected),
                    Truncate("nft: " + stderr, 500),
                    previous.Version);
            }

            _store.Clear();
            return new ApplyOutcome(nameof(ApplyResultStatus.Cleared), null, previous.Version);
        }
        catch (Exception ex)
        {
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                Truncate(ex.Message, 500),
                previous.Version);
        }
    }

    public Task<ApplyOutcome> ApplyAsync(
        DesiredStateDto desired,
        string mode,
        string serverUrl,
        string dataDir,
        Func<HttpClient> createConfirmClient,
        CancellationToken ct = default) =>
        ApplyAsync(desired, mode, serverUrl, dataDir, createConfirmClient, containerPorts: null, ct);

    public async Task<ApplyOutcome> ApplyAsync(
        DesiredStateDto desired,
        string mode,
        string serverUrl,
        string dataDir,
        Func<HttpClient> createConfirmClient,
        IReadOnlyList<ContainerPortMap>? containerPorts,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(createConfirmClient);

        if (!string.Equals(mode, "Enforce", StringComparison.OrdinalIgnoreCase))
        {
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                "Режим «Только наблюдение» — применение пропущено.",
                desired.Version);
        }

        AppliedRulesStore.Snapshot previous;
        try
        {
            previous = _store.LoadOrThrow();
        }
        catch (InvalidOperationException)
        {
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                "хранилище правил повреждено",
                desired.Version);
        }

        if (previous.Version == desired.Version
            && string.Equals(previous.Hash, desired.Hash, StringComparison.OrdinalIgnoreCase)
            && previous.Version > 0
            && !string.IsNullOrWhiteSpace(previous.NftRuleset))
        {
            return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, desired.Version);
        }

        if (!_nft.IsAvailable())
        {
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                "nft не установлен или недоступен",
                desired.Version);
        }

        try
        {
            _legacy.CleanupIfNeeded(previous);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Уборка наследия firewalld");
        }

        previous = StripLegacy(previous);

        var server = ServerAccessGuard.ResolveServer(serverUrl, dataDir);
        var guard = ServerAccessGuard.EnsureServerAccess(desired.Rules, server);
        if (!guard.Ok)
        {
            return new ApplyOutcome(nameof(ApplyResultStatus.Rejected), guard.ErrorRu, desired.Version);
        }

        containerPorts ??= _nft.ListContainerPorts(CmdTimeout);
        var nftText = NftRulesetBuilder.Build(guard.AugmentedRules, containerPorts);
        var pending = AppliedRulesStore.FromNft(desired.Version, desired.Hash, nftText);

        var tx = new AppliedRulesStore.Transaction
        {
            Version = desired.Version,
            Hash = desired.Hash,
            Previous = previous,
            Pending = pending,
            StartedAtUtc = DateTimeOffset.UtcNow,
            Confirmed = false,
        };
        _store.SaveTransaction(tx);

        try
        {
            ApplyScript(nftText);

            using var confirmCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            confirmCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(desired.ConfirmWindowSeconds, 15, 600)));
            var confirmed = await TryConfirmAsync(createConfirmClient, desired, confirmCts.Token)
                .ConfigureAwait(false);
            if (!confirmed)
            {
                RestoreOrDelete(previous);
                _store.ClearTransaction();
                return new ApplyOutcome(
                    nameof(ApplyResultStatus.RolledBack),
                    "откат: нет связи с сервером",
                    desired.Version);
            }

            tx.Confirmed = true;
            _store.SaveTransaction(tx);
            _store.Save(pending);
            _store.ClearTransaction();
            return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, desired.Version);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger?.LogWarning(ex, "Сбой применения nft");
            try { RestoreOrDelete(previous); } catch { /* */ }
            _store.ClearTransaction();
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                Truncate("nft: " + ex.Message, 500),
                desired.Version);
        }
    }

    private void ApplyScript(string script)
    {
        var (code, _, stderr) = _nft.ApplyFile(script, CmdTimeout);
        if (code != 0)
        {
            throw new NftCmdException(string.IsNullOrWhiteSpace(stderr) ? $"код {code}" : stderr.Trim());
        }
    }

    private void RestoreOrDelete(AppliedRulesStore.Snapshot previous)
    {
        if (!string.IsNullOrWhiteSpace(previous.NftRuleset))
        {
            ApplyScript(previous.NftRuleset);
            return;
        }

        var (code, _, stderr) = _nft.DeleteMkFwTable(CmdTimeout);
        if (code != 0)
        {
            throw new NftCmdException(string.IsNullOrWhiteSpace(stderr) ? $"код {code}" : stderr.Trim());
        }
    }

    private static AppliedRulesStore.Snapshot StripLegacy(AppliedRulesStore.Snapshot snap) =>
        new()
        {
            Version = snap.Version,
            Hash = snap.Hash,
            NftRuleset = snap.NftRuleset,
            ZoneRichRules = [],
            ForwardRichRules = [],
            PolicyRichRules = [],
            ForwardPolicyPresent = false,
            DefaultZone = null,
        };

    private static async Task<bool> TryConfirmAsync(
        Func<HttpClient> createConfirmClient,
        DesiredStateDto desired,
        CancellationToken ct)
    {
        try
        {
            using var http = createConfirmClient();
            using var response = await http.PostAsJsonAsync(
                    "api/agent/confirm",
                    new ConfirmRequest { Version = desired.Version, Hash = desired.Hash },
                    JsonOptions,
                    ct)
                .ConfigureAwait(false);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];
}
