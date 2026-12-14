using MkFw.Contracts.Agent;
using MkFw.Server.Data.Entities;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

/// <summary>Опрос итогов Sent-хостов и русские тексты ошибок применения.</summary>
internal static class RolloutSentProbe
{
    public static bool UpdateSentHosts(
        Rollout r,
        Dictionary<Guid, HostEntity> hostMap,
        DateTimeOffset now,
        int timeoutSeconds)
    {
        if (r.Kind == RolloutKind.AgentUpdate)
        {
            return UpdateSentHostsAgentUpdate(r, hostMap, now, timeoutSeconds);
        }

        var changed = false;
        foreach (var rh in r.Hosts.Where(h => h.Status == RolloutHostStatus.Sent).ToList())
        {
            // Хост удалён (FK SetNull) — сразу итог, не ждать вечно.
            if (rh.HostId is null)
            {
                rh.Status = RolloutHostStatus.Failed;
                rh.FinishedAtUtc = now;
                rh.Error = "Хост удалён";
                changed = true;
                continue;
            }

            if (!hostMap.TryGetValue(rh.HostId.Value, out var host))
            {
                rh.Status = RolloutHostStatus.Failed;
                rh.FinishedAtUtc = now;
                rh.Error = "Хост удалён";
                changed = true;
                continue;
            }

            // RequestedVersion ещё 0 (сбой между Sent и записью версии) — таймаут от SentAtUtc.
            if (rh.RequestedVersion <= 0)
            {
                if (rh.SentAtUtc is { } sent0 && (now - sent0).TotalSeconds >= timeoutSeconds)
                {
                    rh.Status = RolloutHostStatus.TimedOut;
                    rh.FinishedAtUtc = now;
                    rh.Error = $"Нет ответа за {timeoutSeconds} с (версия запроса не зафиксирована)";
                    changed = true;
                }

                continue;
            }

            if (host.ApplyStatus is ApplyStatus.PendingClear or ApplyStatus.Cleared
                || (host.Mode == HostMode.MonitorOnly
                    && host.ApplyStatus is ApplyStatus.PendingClear or ApplyStatus.Cleared or ApplyStatus.None
                    && host.DesiredHash is null))
            {
                rh.Status = RolloutHostStatus.Failed;
                rh.FinishedAtUtc = now;
                rh.Error = "Хост переведён в режим наблюдения";
                changed = true;
                continue;
            }

            if (host.AppliedVersion == rh.RequestedVersion
                && host.ApplyStatus == ApplyStatus.Applied
                && !string.IsNullOrEmpty(host.DesiredHash))
            {
                rh.Status = RolloutHostStatus.Applied;
                rh.FinishedAtUtc = now;
                rh.Error = null;
                changed = true;
                continue;
            }

            if (host.DesiredVersion > rh.RequestedVersion)
            {
                rh.Status = RolloutHostStatus.Superseded;
                rh.FinishedAtUtc = now;
                rh.Error = $"Желаемая версия ушла на {host.DesiredVersion}";
                changed = true;
                continue;
            }

            if (host.ApplyStatus is ApplyStatus.Rejected or ApplyStatus.RolledBack
                && host.DesiredVersion == rh.RequestedVersion)
            {
                rh.Status = RolloutHostStatus.Failed;
                rh.FinishedAtUtc = now;
                rh.Error = Truncate(host.ApplyError ?? RolloutDisplay.ApplyStatusRu(host.ApplyStatus), 1024);
                changed = true;
                continue;
            }

            if (rh.SentAtUtc is { } sent && (now - sent).TotalSeconds >= timeoutSeconds)
            {
                rh.Status = RolloutHostStatus.TimedOut;
                rh.FinishedAtUtc = now;
                rh.Error = $"Нет ответа за {timeoutSeconds} с";
                changed = true;
            }
        }

        return changed;
    }

    private static bool UpdateSentHostsAgentUpdate(
        Rollout r,
        Dictionary<Guid, HostEntity> hostMap,
        DateTimeOffset now,
        int timeoutSeconds)
    {
        var changed = false;
        var target = r.TargetAgentVersion ?? "";
        foreach (var rh in r.Hosts.Where(h => h.Status == RolloutHostStatus.Sent).ToList())
        {
            if (rh.HostId is null || !hostMap.TryGetValue(rh.HostId.Value, out var host))
            {
                rh.Status = RolloutHostStatus.Failed;
                rh.FinishedAtUtc = now;
                rh.Error = "Хост удалён";
                changed = true;
                continue;
            }

            if (host.UpdateStatus == HostUpdateStatus.Installed
                || (!string.IsNullOrEmpty(target)
                    && string.Equals(host.AgentVersion, target, StringComparison.Ordinal)
                    && host.UpdateRequestId is not null))
            {
                rh.Status = RolloutHostStatus.Applied;
                rh.FinishedAtUtc = now;
                rh.Error = null;
                changed = true;
                continue;
            }

            // запрос хоста выдан позже этой строки (другая выкатка, например после отмены этой) —
            // итог хоста к этой строке не относится (в RolloutHost нет RequestId; запрос = момент отправки)
            // (только для отменённой: активную выкатку обновления на тот же хост второй запустить нельзя — конфликт)
            if (r.Status == RolloutStatus.Cancelled
                && host.UpdateRequestedAtUtc is { } reqAt && rh.SentAtUtc is { } rowSent
                && reqAt > rowSent.AddMilliseconds(1))
            {
                rh.Status = RolloutHostStatus.Superseded;
                rh.FinishedAtUtc = now;
                rh.Error = "Заменено более поздним обновлением";
                changed = true;
                continue;
            }

            // закрытие запроса самой отменой («Cancelled») — не итог агента: строка остаётся «Отправлено»
            // до позднего Installed/RolledBack/Failed от агента или до таймаута ниже
            var closedByCancel = host.UpdateStatus == HostUpdateStatus.Failed
                                 && string.Equals(host.UpdateReason, "Cancelled", StringComparison.Ordinal);
            if (host.UpdateStatus is HostUpdateStatus.RolledBack or HostUpdateStatus.Failed
                && host.UpdateRequestId is not null
                && !closedByCancel)
            {
                rh.Status = host.UpdateStatus == HostUpdateStatus.RolledBack
                    ? RolloutHostStatus.RolledBack
                    : RolloutHostStatus.Failed;
                rh.FinishedAtUtc = now;
                // только краткая русская причина — сырой лог в карточке хоста под «Подробности»
                rh.Error = Truncate(
                    AgentUpdateResultService.ShortReason(host.UpdateReason, host.UpdateDetail),
                    1024);
                changed = true;
                continue;
            }

            if (rh.SentAtUtc is { } sent && (now - sent).TotalSeconds >= timeoutSeconds)
            {
                rh.Status = RolloutHostStatus.TimedOut;
                rh.FinishedAtUtc = now;
                rh.Error = $"Нет ответа за {timeoutSeconds} с";
                changed = true;
            }
        }

        return changed;
    }

    public static string DisplayName(RolloutHost rh, Dictionary<Guid, HostEntity> hostMap)
    {
        if (!string.IsNullOrEmpty(rh.HostName))
        {
            return rh.HostName;
        }

        if (rh.HostId is Guid id && hostMap.TryGetValue(id, out var h))
        {
            return h.Hostname;
        }

        return rh.HostId?.ToString("D") ?? "—";
    }

    public static string Truncate(string? v, int max) =>
        string.IsNullOrEmpty(v) ? "" : v.Length <= max ? v : v[..max];
}
