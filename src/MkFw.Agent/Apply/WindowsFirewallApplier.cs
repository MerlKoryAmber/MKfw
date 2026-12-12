using System.Net.Http.Json;
using System.Text.Json;
using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>Применение через группу правил MKFW + «прозрачное» включение профилей.</summary>
public sealed class WindowsFirewallApplier : IHostApplier
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly IWindowsFirewall _fw;
    private readonly AppliedRulesStore _store;
    private readonly ILogger? _logger;

    public WindowsFirewallApplier(IWindowsFirewall fw, AppliedRulesStore store, ILogger? logger = null)
    {
        _fw = fw;
        _store = store;
        _logger = logger;
    }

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
                RestoreSnapshot(previous);
                _store.ClearTransaction();
                return new ApplyOutcome(
                    nameof(ApplyResultStatus.RolledBack),
                    "откат: перезапуск/перезагрузка",
                    tx.Version);
            }

            if (!string.IsNullOrWhiteSpace(tx.Pending?.WindowsRulesJson))
            {
                ApplyPending(tx.Pending!);
                _store.Save(tx.Pending);
            }

            _store.ClearTransaction();
            return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, tx.Version);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Откат Windows Firewall после перезапуска агента");
            try { RestoreSnapshot(previous); } catch { /* */ }
            _store.ClearTransaction();
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                Truncate("windows: " + ex.Message, 500),
                tx.Version);
        }
    }

    /// <summary>
    /// Старт: если store говорит «применено», а правил MKFW нет — переприменить.
    /// </summary>
    public void EnsureAppliedAtStartup()
    {
        if (_store.LoadTransaction() is not null)
        {
            return;
        }

        var (status, snap) = _store.TryLoad();
        if (status != AppliedRulesStore.LoadStatus.Ok || snap.Version <= 0)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(snap.WindowsRulesJson))
        {
            return;
        }

        try
        {
            var existing = _fw.ListMkFwRules();
            if (existing.Count > 0)
            {
                return;
            }

            ApplyPending(snap);
            _logger?.LogInformation(
                "Правила MKFW восстановлены из хранилища (v{Version})", snap.Version);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Не удалось восстановить правила MKFW при старте");
        }
    }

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
            _fw.RemoveMkFwRules();
            if (previous.WindowsProfiles.Count > 0)
            {
                _fw.SetProfiles(previous.WindowsProfiles);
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

    public async Task<ApplyOutcome> ApplyAsync(
        DesiredStateDto desired,
        string mode,
        string serverUrl,
        string dataDir,
        Func<HttpClient> createConfirmClient,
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

        if (_fw.LocalRulesBlockedByGpo)
        {
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                _fw.GpoBlockReasonRu
                ?? "Локальные правила файрвола запрещены групповой политикой домена",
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
            && !string.IsNullOrWhiteSpace(previous.WindowsRulesJson))
        {
            return new ApplyOutcome(nameof(ApplyResultStatus.Applied), null, desired.Version);
        }

        var server = ServerAccessGuard.ResolveServer(serverUrl, dataDir);
        var guard = ServerAccessGuard.EnsureServerAccess(desired.Rules, server);
        if (!guard.Ok)
        {
            return new ApplyOutcome(nameof(ApplyResultStatus.Rejected), guard.ErrorRu, desired.Version);
        }

        // дополнительно: вырезать сервер из запретов на уровне builder (на случай)
        // копия: состояние «до» не должно меняться вместе с объектами, которые правит включение профилей
        var currentProfiles = _fw.GetProfiles()
            .Select(p => new WindowsProfileState
            {
                Name = p.Name,
                ProfileBit = p.ProfileBit,
                Enabled = p.Enabled,
                DefaultInbound = p.DefaultInbound,
                DefaultOutbound = p.DefaultOutbound,
            })
            .ToList();
        // при первом применении сохраняем исходные профили; при повторном — из previous
        var profilesToRestore = previous.WindowsProfiles.Count > 0
            ? previous.WindowsProfiles
            : currentProfiles;

        var ctx = new WindowsBuildContext
        {
            AnyProfileDefaultInboundBlock = _fw.AnyProfileDefaultInboundBlock(),
            ServerAddresses = server.Addresses.Select(a => a.ToString()).ToList(),
        };
        var winRules = WindowsRuleSetBuilder.Build(guard.AugmentedRules, ctx);
        var rulesJson = JsonSerializer.Serialize(winRules, JsonOptions);
        var pending = AppliedRulesStore.FromWindows(
            desired.Version, desired.Hash, rulesJson, profilesToRestore);

        // Первое применение: «прежний» снимок пуст — запомнить исходные профили, иначе откат
        // снимет правила, но оставит файрвол включённым (ревью Claude 13.12).
        if (previous.WindowsProfiles.Count == 0)
        {
            previous.WindowsProfiles = currentProfiles.ToList();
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
        _store.SaveTransaction(tx);

        try
        {
            _fw.ReplaceMkFwRules(winRules);
            _fw.ApplyTransparentEnable(currentProfiles);

            using var confirmCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            confirmCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(desired.ConfirmWindowSeconds, 15, 600)));
            var confirmed = await TryConfirmAsync(createConfirmClient, desired, confirmCts.Token)
                .ConfigureAwait(false);
            if (!confirmed)
            {
                RestoreSnapshot(previous);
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
            _logger?.LogWarning(ex, "Сбой применения Windows Firewall");
            try { RestoreSnapshot(previous); } catch { /* */ }
            _store.ClearTransaction();
            return new ApplyOutcome(
                nameof(ApplyResultStatus.Rejected),
                Truncate("windows: " + ex.Message, 500),
                desired.Version);
        }
    }

    private void ApplyPending(AppliedRulesStore.Snapshot snap)
    {
        var rules = DeserializeRules(snap.WindowsRulesJson);
        _fw.ReplaceMkFwRules(rules);
        var current = _fw.GetProfiles();
        _fw.ApplyTransparentEnable(current);
    }

    private void RestoreSnapshot(AppliedRulesStore.Snapshot previous)
    {
        var rules = DeserializeRules(previous.WindowsRulesJson);
        if (rules.Count > 0)
        {
            _fw.ReplaceMkFwRules(rules);
            if (previous.WindowsProfiles.Count > 0)
            {
                // после отката к предыдущему MKFW-набору — снова «прозрачное» включение
                _fw.ApplyTransparentEnable(previous.WindowsProfiles);
            }

            return;
        }

        _fw.RemoveMkFwRules();
        if (previous.WindowsProfiles.Count > 0)
        {
            _fw.SetProfiles(previous.WindowsProfiles);
        }
    }

    private static List<WindowsFirewallRuleSpec> DeserializeRules(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        return JsonSerializer.Deserialize<List<WindowsFirewallRuleSpec>>(json, JsonOptions) ?? [];
    }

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
