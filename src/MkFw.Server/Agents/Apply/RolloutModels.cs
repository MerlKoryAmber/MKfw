using System.Security.Cryptography;
using System.Text;
using MkFw.Server.Agents;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

public sealed record RolloutListItem(
    Guid Id,
    RolloutKind Kind,
    string KindRu,
    Guid? PolicyId,
    string PolicyName,
    string? TargetAgentVersion,
    RolloutStatus Status,
    string StatusRu,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? FinishedAtUtc,
    int HostTotal,
    int HostApplied,
    int HostFailed,
    bool IsActive);

public sealed record RolloutDetail(
    Guid Id,
    RolloutKind Kind,
    string KindRu,
    Guid? PolicyId,
    string PolicyName,
    string? TargetAgentVersion,
    string PolicyHash,
    int BatchSize,
    RolloutStatus Status,
    string StatusRu,
    string? PauseReason,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? FinishedAtUtc,
    int HostTotal,
    int HostApplied,
    int HostFailed,
    int HostTimedOut,
    int HostSkipped,
    int HostSuperseded,
    IReadOnlyList<RolloutHostRow> Hosts);

public sealed record AgentUpdateHostCandidate(
    Guid HostId,
    string Hostname,
    OsFamily OsFamily,
    string AgentVersion,
    string? PackageFormat,
    bool Online,
    bool Eligible,
    string NoteRu,
    bool DefaultPilot);

public sealed record RolloutHostRow(
    Guid? HostId,
    string Hostname,
    OsFamily OsFamily,
    int Stage,
    string StageRu,
    RolloutHostStatus Status,
    string StatusRu,
    long RequestedVersion,
    DateTimeOffset? SentAtUtc,
    DateTimeOffset? FinishedAtUtc,
    string? Error);

public sealed record RolloutHostCandidate(
    Guid HostId,
    string Hostname,
    OsFamily OsFamily,
    bool Online,
    string ChangeRu,
    bool DefaultPilot);

public sealed record HostActiveRolloutRef(
    Guid RolloutId,
    string PolicyName,
    int Stage);

public static class RolloutDisplay
{
    public static readonly RolloutStatus[] ActiveStatuses =
    [
        RolloutStatus.Running,
        RolloutStatus.WaitingApproval,
        RolloutStatus.Paused,
    ];

    public static string StatusRu(RolloutStatus s) => s switch
    {
        RolloutStatus.Running => "Идёт",
        RolloutStatus.WaitingApproval => "Ожидает продолжения",
        RolloutStatus.Paused => "На паузе",
        RolloutStatus.Completed => "Завершена",
        RolloutStatus.Cancelled => "Отменена",
        _ => "Неизвестный статус",
    };

    public static string HostStatusRu(RolloutHostStatus s) => s switch
    {
        RolloutHostStatus.Queued => "В очереди",
        RolloutHostStatus.Sent => "Отправлено",
        RolloutHostStatus.Applied => "Применено",
        RolloutHostStatus.Failed => "Сбой",
        RolloutHostStatus.TimedOut => "Таймаут",
        RolloutHostStatus.Skipped => "Пропущен",
        RolloutHostStatus.Superseded => "Перекрыто",
        RolloutHostStatus.RolledBack => "Откат выполнен",
        _ => "Неизвестный статус",
    };

    public static string ApplyStatusRu(ApplyStatus s) => s switch
    {
        ApplyStatus.None => "нет",
        ApplyStatus.Pending => "ожидает агента",
        ApplyStatus.Applied => "применено",
        ApplyStatus.Rejected => "отклонено агентом",
        ApplyStatus.RolledBack => "откат",
        ApplyStatus.PendingClear => "снятие правил",
        ApplyStatus.Cleared => "правила сняты",
        _ => "неизвестный итог применения",
    };

    public static string StageRu(int stage) =>
        stage <= 0 ? "Пробные" : $"Порция {stage}";

    public static string KindRu(RolloutKind k) => k switch
    {
        RolloutKind.Policy => "Политика",
        RolloutKind.AgentUpdate => "Обновление агента",
        _ => "Выкатка",
    };

    public static bool IsTerminalOk(RolloutHostStatus s) =>
        s is RolloutHostStatus.Applied or RolloutHostStatus.Skipped or RolloutHostStatus.Superseded;

    public static bool IsFailure(RolloutHostStatus s) =>
        s is RolloutHostStatus.Failed or RolloutHostStatus.TimedOut or RolloutHostStatus.RolledBack;
}

public static class RolloutPlanner
{
    /// <summary>
    /// Хеш содержимого: Enabled, входящие по умолчанию, развёрнутые правила (значения NetObject), назначения.
    /// Name / Description / Version / Comment не входят.
    /// </summary>
    public static string ComputePolicyHash(Policy policy, IReadOnlyDictionary<Guid, NetObject>? objects = null)
    {
        var sb = new StringBuilder();
        sb.Append(policy.Enabled).Append('|')
            .Append(policy.InboundDefault?.ToString() ?? "").Append('\n');
        foreach (var r in policy.Rules.OrderBy(x => x.Order).ThenBy(x => x.Id))
        {
            var ports = ExpandPorts(r, objects);
            var addrs = ExpandAddresses(r, objects);
            sb.Append(r.Order).Append('|')
                .Append(r.Direction).Append('|')
                .Append(r.Action).Append('|')
                .Append(r.Protocol).Append('|')
                .Append(ports).Append('|')
                .Append(addrs).Append('|')
                .Append(r.ServiceObjectId).Append('|')
                .Append(r.AddressObjectId).Append('|')
                .Append(r.Enabled).Append('\n');
        }

        foreach (var a in policy.Assignments.OrderBy(x => x.HostGroupId))
        {
            sb.Append(a.HostGroupId).Append('|').Append(a.Enabled).Append('\n');
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string ExpandPorts(PolicyRule r, IReadOnlyDictionary<Guid, NetObject>? objects)
    {
        if (r.ServiceObjectId is Guid sid && objects is not null && objects.TryGetValue(sid, out var so))
        {
            return so.Value;
        }

        return r.Ports ?? "";
    }

    private static string ExpandAddresses(PolicyRule r, IReadOnlyDictionary<Guid, NetObject>? objects)
    {
        if (r.AddressObjectId is Guid aid && objects is not null && objects.TryGetValue(aid, out var ao))
        {
            return ao.Value;
        }

        return r.RemoteAddresses ?? "";
    }

    /// <summary>Пробные по умолчанию: до 2 хостов в сети (по имени), иначе сколько есть онлайн.</summary>
    public static IReadOnlyList<Guid> SelectDefaultPilots(
        IReadOnlyList<(Guid HostId, string Hostname, bool Online)> hosts)
    {
        return hosts
            .Where(h => h.Online)
            .OrderBy(h => h.Hostname, StringComparer.OrdinalIgnoreCase)
            .Take(2)
            .Select(h => h.HostId)
            .ToList();
    }

    /// <summary>Фиксирует этапы: stage 0 = пробные (по имени), далее порции по batchSize (остальные по имени).</summary>
    public static IReadOnlyList<(Guid HostId, int Stage)> BuildStages(
        IReadOnlyList<(Guid HostId, string Hostname)> all,
        IReadOnlySet<Guid> pilots,
        int batchSize)
    {
        if (batchSize < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(batchSize));
        }

        var ordered = all.OrderBy(h => h.Hostname, StringComparer.OrdinalIgnoreCase).ToList();
        var result = new List<(Guid, int)>();
        foreach (var h in ordered.Where(h => pilots.Contains(h.HostId)))
        {
            result.Add((h.HostId, 0));
        }

        var rest = ordered.Where(h => !pilots.Contains(h.HostId)).ToList();
        var stage = 1;
        for (var i = 0; i < rest.Count; i += batchSize)
        {
            foreach (var h in rest.Skip(i).Take(batchSize))
            {
                result.Add((h.HostId, stage));
            }

            stage++;
        }

        return result;
    }

    public static int CountBatchStages(int totalHosts, int pilotCount, int batchSize)
    {
        var rest = Math.Max(0, totalHosts - pilotCount);
        if (rest == 0 || batchSize < 1)
        {
            return 0;
        }

        return (rest + batchSize - 1) / batchSize;
    }

    public static RolloutListItem ToListItem(Rollout r)
    {
        var applied = r.Hosts.Count(h => h.Status == RolloutHostStatus.Applied);
        var failed = r.Hosts.Count(h => RolloutDisplay.IsFailure(h.Status));
        return new RolloutListItem(
            r.Id, r.Kind, RolloutDisplay.KindRu(r.Kind), r.PolicyId, r.PolicyName, r.TargetAgentVersion,
            r.Status, RolloutDisplay.StatusRu(r.Status),
            r.CreatedBy, r.CreatedAtUtc, r.FinishedAtUtc,
            r.Hosts.Count, applied, failed, RolloutDisplay.ActiveStatuses.Contains(r.Status));
    }

    public static RolloutDetail ToDetail(Rollout r)
    {
        var rows = r.Hosts
            .OrderBy(h => h.Stage)
            .ThenBy(h => h.HostName, StringComparer.OrdinalIgnoreCase)
            .Select(h => new RolloutHostRow(
                h.HostId,
                string.IsNullOrEmpty(h.HostName) ? (h.Host?.Hostname ?? h.HostId?.ToString("D") ?? "—") : h.HostName,
                h.Host?.OsFamily ?? OsFamily.Linux,
                h.Stage,
                RolloutDisplay.StageRu(h.Stage),
                h.Status,
                RolloutDisplay.HostStatusRu(h.Status),
                h.RequestedVersion,
                h.SentAtUtc,
                h.FinishedAtUtc,
                h.Error))
            .ToList();
        return new RolloutDetail(
            r.Id, r.Kind, RolloutDisplay.KindRu(r.Kind), r.PolicyId, r.PolicyName, r.TargetAgentVersion,
            r.PolicyHash, r.BatchSize, r.Status,
            RolloutDisplay.StatusRu(r.Status), r.PauseReason, r.CreatedBy, r.CreatedAtUtc, r.FinishedAtUtc,
            r.Hosts.Count,
            r.Hosts.Count(h => h.Status == RolloutHostStatus.Applied),
            r.Hosts.Count(h => h.Status is RolloutHostStatus.Failed or RolloutHostStatus.RolledBack),
            r.Hosts.Count(h => h.Status == RolloutHostStatus.TimedOut),
            r.Hosts.Count(h => h.Status == RolloutHostStatus.Skipped),
            r.Hosts.Count(h => h.Status == RolloutHostStatus.Superseded),
            rows);
    }
}
