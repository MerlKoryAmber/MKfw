using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>
/// Применение на Windows (ADR-0008): набор ставится в WFP сверху вниз, затем читается обратно.
/// «Применено» — только если в системе стоит ровно этот набор.
/// </summary>
public sealed class WindowsApplier(
    IPacketFilter filter,
    IWindowsFirewallPolicy policy,
    AppliedRulesStore store,
    Action removeLegacyRules,
    ILogger? logger = null) : IHostApplier
{
    public ApplyOutcome? RecoverIncompleteTransaction()
    {
        var tx = store.LoadTransaction();
        if (tx is null)
        {
            return DropLegacySet();
        }

        try
        {
            if (!tx.Confirmed)
            {
                Restore(tx.Previous);
                store.ClearTransaction();
                return new ApplyOutcome(nameof(ApplyResultStatus.RolledBack), "откат: перезапуск/перезагрузка", tx.Version);
            }

            if (tx.Pending is { WindowsFilters.Count: > 0 } pending)
            {
                Install(pending.WindowsFilters);
                store.Save(pending);
            }

            store.ClearTransaction();
            return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, tx.Version);
        }
        catch (Exception ex)
        {
            // транзакцию не снимаем: следующий опрос повторит откат, пока он не удастся
            logger?.LogWarning(ex, "Откат правил WFP после перезапуска агента");
            return new ApplyOutcome(nameof(ApplyResultStatus.Rejected), Describe(ex), tx.Version);
        }
    }

    /// <summary>
    /// Стоит ли подтверждённый набор; снятые фильтры возвращаются.
    /// null — набора нет, проверять нечего.
    /// </summary>
    public ApplyOutcome? EnsureApplied()
    {
        if (store.LoadTransaction() is not null)
        {
            return null;
        }

        var (status, snap) = store.TryLoad();
        if (status != AppliedRulesStore.LoadStatus.Ok || snap.Version <= 0 || snap.WindowsFilters.Count == 0)
        {
            return null;
        }

        try
        {
            if (!IsInstalled(snap.WindowsFilters))
            {
                Install(snap.WindowsFilters);
                logger?.LogWarning("Фильтры MK FW были сняты с хоста — набор v{Version} возвращён", snap.Version);
            }

            return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, snap.Version);
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Правила MK FW не действуют");
            return new ApplyOutcome(nameof(ApplyResultStatus.Rejected), Describe(ex), snap.Version);
        }
    }

    public ApplyOutcome ClearAll()
    {
        var (_, previous) = store.TryLoad();
        try
        {
            filter.Clear();
            store.Clear(); // сразу: иначе следующая сверка вернёт снятое
        }
        catch (Exception ex)
        {
            return new ApplyOutcome(nameof(ApplyResultStatus.Rejected), Describe(ex), previous.Version);
        }

        try
        {
            removeLegacyRules();
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Правила старого вида не сняты");
        }

        return new ApplyOutcome(nameof(ApplyResultStatus.Cleared), null, previous.Version);
    }

    public async Task<ApplyOutcome> ApplyAsync(
        DesiredStateDto desired,
        string mode,
        string serverUrl,
        string dataDir,
        Func<HttpClient> createConfirmClient,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(desired);
        ArgumentNullException.ThrowIfNull(createConfirmClient);
        ApplyOutcome Rejected(string? error) => new(nameof(ApplyResultStatus.Rejected), error, desired.Version);

        if (!string.Equals(mode, "Enforce", StringComparison.OrdinalIgnoreCase))
        {
            return Rejected("Режим «Только наблюдение» — применение пропущено.");
        }

        AppliedRulesStore.Snapshot previous;
        AppliedRulesStore.Snapshot pending;
        try
        {
            previous = store.LoadOrThrow();
            if (previous.Version == desired.Version
                && previous.Version > 0
                && string.Equals(previous.Hash, desired.Hash, StringComparison.OrdinalIgnoreCase)
                && previous.WindowsFilters.Count > 0
                && IsInstalled(previous.WindowsFilters))
            {
                return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, desired.Version);
            }

            var server = ServerAccessGuard.ResolveServer(serverUrl, dataDir);
            var guard = ServerAccessGuard.EnsureServerAccess(desired.Rules, server);
            if (!guard.Ok)
            {
                return Rejected(guard.ErrorRu);
            }

            pending = AppliedRulesStore.FromWindows(desired.Version, desired.Hash, WfpRuleSet.Build(guard.AugmentedRules));
        }
        catch (Exception ex)
        {
            return Rejected(Describe(ex));
        }

        var tx = new AppliedRulesStore.Transaction
        {
            Version = desired.Version,
            Hash = desired.Hash,
            Previous = previous,
            Pending = pending,
            StartedAtUtc = DateTimeOffset.UtcNow,
            Confirmed = false,
        };
        store.SaveTransaction(tx);

        try
        {
            Install(pending.WindowsFilters);
            using var confirmCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            confirmCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(desired.ConfirmWindowSeconds, 15, 600)));
            if (!await ApplyConfirm.TryAsync(createConfirmClient, desired, confirmCts.Token).ConfigureAwait(false))
            {
                Restore(previous);
                store.ClearTransaction();
                return new ApplyOutcome(nameof(ApplyResultStatus.RolledBack), "откат: нет связи с сервером", desired.Version);
            }

            tx.Confirmed = true;
            store.SaveTransaction(tx);
            store.Save(pending);
            store.ClearTransaction();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger?.LogWarning(ex, "Сбой применения WFP");
            try
            {
                Restore(previous);
                store.ClearTransaction();
            }
            catch (Exception back)
            {
                // незавершённая транзакция остаётся — откат повторит следующий опрос
                logger?.LogError(back, "Откат WFP не удался");
            }

            return Rejected(Describe(ex));
        }

        // набор уже подтверждён: сбой ниже его не отменяет
        try
        {
            removeLegacyRules();
            policy.TurnOff();
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Файрвол Windows не выключен локальной политикой");
        }

        return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, desired.Version);
    }

    private void Install(IReadOnlyList<WfpFilterSpec> filters)
    {
        filter.Replace(filters);
        if (!IsInstalled(filters))
        {
            throw new InvalidOperationException("набор записан, но в системе стоит другой");
        }
    }

    private bool IsInstalled(IReadOnlyList<WfpFilterSpec> filters)
    {
        var now = filter.List();
        return now.Count == filters.Count && !filters.Where((f, i) => !now.ContainsKey(f.Key(i))).Any();
    }

    private void Restore(AppliedRulesStore.Snapshot? previous)
    {
        if (previous is { WindowsFilters.Count: > 0 })
        {
            Install(previous.WindowsFilters);
            return;
        }

        filter.Clear();
    }

    /// <summary>Набор старого вида (правила файрвола Windows, до 0.16.0) снимается: он в WFP не переводится.</summary>
    private ApplyOutcome? DropLegacySet()
    {
        var (status, snap) = store.TryLoad();
        if (status != AppliedRulesStore.LoadStatus.Ok || string.IsNullOrWhiteSpace(snap.WindowsRulesJson))
        {
            return null;
        }

        try
        {
            removeLegacyRules();
            store.Clear();
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                "Правила старого вида сняты после обновления агента — нажмите «Применить».",
                snap.Version);
        }
        catch (Exception ex)
        {
            return new ApplyOutcome(nameof(ApplyResultStatus.Rejected), Describe(ex), snap.Version);
        }
    }

    private static string Describe(Exception ex)
    {
        var text = "windows: " + ex.Message;
        return text.Length <= 500 ? text : text[..500];
    }
}