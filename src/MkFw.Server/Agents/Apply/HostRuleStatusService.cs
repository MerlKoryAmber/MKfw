using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

/// <summary>Что с правилами на хосте — для списка, карточки и главной.</summary>
public sealed class HostRuleStatus
{
    /// <summary>На хосте стоит не то, что агент применил: действие — «Вернуть».</summary>
    public bool Drift { get; init; }

    /// <summary>В панели набор новее, чем на хосте, либо набора на хосте нет: действие — «Применить».</summary>
    public bool NotApplied { get; init; }

    public string? NotAppliedHintRu { get; init; }

    /// <summary>Отказ, откат или неудачная проверка.</summary>
    public bool Failed { get; init; }

    public bool RestoreRequested { get; init; }

    public DateTimeOffset? DriftSinceUtc { get; init; }

    public DriftDetails? Details { get; init; }

    public DriftAction? OwnAction { get; init; }

    public DriftOfflineAction? OwnOfflineAction { get; init; }

    public required EffectiveHostConfig Effective { get; init; }

    public required string TextRu { get; init; }

    /// <summary>С оговоркой о давности, если связи нет: панель не обещает того, чего не знает.</summary>
    public string TextFor(HostConnectionStatus connection, DateTimeOffset? lastSeenUtc)
    {
        if (connection != HostConnectionStatus.Offline || TextRu == NoRules || lastSeenUtc is not { } seen)
        {
            return TextRu;
        }

        return $"{TextRu}, по данным на {seen.ToOffset(TimeSpan.FromHours(3)).ToString("dd.MM HH:mm", CultureInfo.InvariantCulture)} МСК, связи нет";
    }

    public const string NoRules = "—";
}

public sealed class HostRuleStatusService(
    MkFwDbContext db,
    EffectiveHostConfigService effective,
    HostApplyService apply)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>Все принятые хосты; одним проходом, без запросов на каждый хост.</summary>
    public Task<IReadOnlyDictionary<Guid, HostRuleStatus>> GetAllAsync(CancellationToken ct = default) =>
        LoadAsync(db.Hosts, ct);

    public async Task<HostRuleStatus?> GetAsync(Guid hostId, CancellationToken ct = default) =>
        (await LoadAsync(db.Hosts.Where(h => h.Id == hostId), ct).ConfigureAwait(false)).GetValueOrDefault(hostId);

    private async Task<IReadOnlyDictionary<Guid, HostRuleStatus>> LoadAsync(IQueryable<HostEntity> query, CancellationToken ct)
    {
        var hosts = await query.AsNoTracking()
            .Include(h => h.Tags)
            .Where(h => !h.IsRevoked && h.ApprovalState == ApprovalState.Approved)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        var configs = await effective.ResolveManyAsync(hosts, ct).ConfigureAwait(false);
        var enforced = hosts.Where(h => configs[h.Id].Mode == HostMode.Enforce).Select(h => h.Id).ToList();
        var interfaces = await db.HostStates.AsNoTracking()
            .Where(s => enforced.Contains(s.HostId))
            .Select(s => new { s.HostId, s.InterfacesJson })
            .ToDictionaryAsync(s => s.HostId, s => s.InterfacesJson, ct)
            .ConfigureAwait(false);
        var (addresses, linuxPorts, windowsPorts) = await apply.GetManagementCompilePartsAsync(ct).ConfigureAwait(false);

        var result = new Dictionary<Guid, HostRuleStatus>();
        foreach (var h in hosts)
        {
            var cfg = configs[h.Id];
            var changed = false;
            string? compileError = null;
            if (cfg.Mode == HostMode.Enforce)
            {
                var compiled = apply.CompileCoverageWithParts(
                    h, cfg, HostApplyService.ParseOwnSubnets(interfaces.GetValueOrDefault(h.Id)), addresses, linuxPorts, windowsPorts);
                compileError = compiled.Ok ? null : compiled.ErrorRu;
                changed = !compiled.Ok || !string.Equals(compiled.Hash, h.DesiredHash, StringComparison.OrdinalIgnoreCase);
            }

            result[h.Id] = Build(h, cfg, changed, compileError);
        }

        return result;
    }

    internal static HostRuleStatus Build(HostEntity h, EffectiveHostConfig cfg, bool changed, string? compileError)
    {
        var parts = new List<string>();
        var enforce = cfg.Mode == HostMode.Enforce;
        var standing = h.AppliedVersion > 0;
        var noSet = standing && h.DriftState == DriftState.NoSet && h.ApplyStatus != ApplyStatus.Pending;
        var drift = standing && h.DriftState == DriftState.Drift;
        var error = standing && h.DriftState == DriftState.Error;
        var refused = enforce && h.ApplyStatus is ApplyStatus.Rejected or ApplyStatus.RolledBack;

        if (h.ApplyStatus == ApplyStatus.PendingClear)
        {
            parts.Add("Снимаются");
        }
        else if (!enforce)
        {
            if (standing && !noSet)
            {
                parts.Add("Правила ещё стоят");
            }
        }
        else
        {
            if (h.ApplyStatus == ApplyStatus.Pending)
            {
                parts.Add("Ждёт агента");
            }
            else if (refused)
            {
                parts.Add(h.ApplyStatus == ApplyStatus.Rejected ? "Отклонено агентом" : "Откат");
            }

            if (drift)
            {
                parts.Add(h.RestoreRequestId is null ? "Расхождение" : "Расхождение, возврат запрошен");
            }

            if (error)
            {
                parts.Add("Проверка не удалась");
            }

            if (noSet)
            {
                parts.Add("Набора на хосте нет");
            }
            else if (changed)
            {
                parts.Add("Не применено");
            }

            if (parts.Count == 0)
            {
                parts.Add("Применено");
            }
        }

        return new HostRuleStatus
        {
            Drift = enforce && drift,
            NotApplied = enforce && (changed || noSet),
            Failed = refused || (enforce && error),
            RestoreRequested = h.RestoreRequestId is not null,
            DriftSinceUtc = h.DriftSinceUtc,
            Details = Parse(h.DriftJson),
            OwnAction = h.DriftAction,
            OwnOfflineAction = h.DriftOfflineAction,
            Effective = cfg,
            NotAppliedHintRu = compileError is not null ? $"Набор из панели собрать нельзя: {compileError}"
                : noSet ? "Агент не хранит ни одного набора, например его переустановили. Нажмите «Применить» внизу вкладки."
                : "В панели набор новее, чем на хосте. Чтобы он встал, нажмите «Применить» внизу вкладки.",
            TextRu = parts.Count == 0 ? HostRuleStatus.NoRules : string.Join(" · ", parts),
        };
    }

    private static DriftDetails? Parse(string? json)
    {
        try
        {
            return string.IsNullOrWhiteSpace(json) ? null : JsonSerializer.Deserialize<DriftDetails>(json, Json);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
