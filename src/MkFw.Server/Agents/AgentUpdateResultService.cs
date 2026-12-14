using System.Text;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents;

public sealed class AgentUpdateResultService(MkFwDbContext db, IAuditService audit)
{
    public const int MaxDetailBytes = 2048;

    /// <summary>Лимит тела POST /update-result (~16 КБ).</summary>
    public const int MaxBodyBytes = 16 * 1024;

    private static readonly HashSet<string> AllowedStatuses = new(StringComparer.OrdinalIgnoreCase)
    {
        "Started", "Installed", "RolledBack", "Failed",
    };

    private static readonly HashSet<HostUpdateStatus> TerminalStatuses =
    [
        HostUpdateStatus.Installed,
        HostUpdateStatus.RolledBack,
        HostUpdateStatus.Failed,
    ];

    public async Task AcceptAsync(Guid hostId, UpdateResultRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestId == Guid.Empty)
        {
            throw new AgentProtocolException("Пустой requestId.") { StatusCode = StatusCodes.Status400BadRequest };
        }

        if (!AllowedStatuses.Contains(request.Status))
        {
            throw new AgentProtocolException("Неизвестный статус обновления.")
            {
                StatusCode = StatusCodes.Status400BadRequest,
            };
        }

        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, ct).ConfigureAwait(false);
        if (host is null || host.IsRevoked || host.ApprovalState != ApprovalState.Approved)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        if (host.UpdateRequestId != request.RequestId)
        {
            // чужой/старый отчёт — игнор без ошибки (повтор или гонка)
            return;
        }

        var detail = TruncateDetail(request.Detail);
        var reason = Truncate(request.Reason, 64);
        var now = DateTimeOffset.UtcNow;
        var status = request.Status.Trim();

        // конечный статус не откатывается поздним Started
        if (string.Equals(status, "Started", StringComparison.OrdinalIgnoreCase)
            && TerminalStatuses.Contains(host.UpdateStatus))
        {
            return;
        }

        host.UpdateReason = reason;
        host.UpdateDetail = detail;

        if (string.Equals(status, "Started", StringComparison.OrdinalIgnoreCase))
        {
            host.UpdateStatus = HostUpdateStatus.Started;
        }
        else if (string.Equals(status, "Installed", StringComparison.OrdinalIgnoreCase))
        {
            var to = AgentVersion.IsValid(request.ToVersion) ? request.ToVersion.Trim() : null;
            if (to is null
                || string.IsNullOrWhiteSpace(host.UpdateTargetVersion)
                || !string.Equals(to, host.UpdateTargetVersion, StringComparison.Ordinal))
            {
                // Installed только если ToVersion == UpdateTargetVersion
                host.UpdateStatus = HostUpdateStatus.Failed;
                host.UpdateReason = "VersionMismatch";
                host.UpdateDetail = TruncateDetail(
                    $"Installed с ToVersion={request.ToVersion}, целевая={host.UpdateTargetVersion}");
                host.UpdateFinishedAtUtc = now;
                host.UpdateAllowNoRollback = false;
            }
            else
            {
                host.UpdateStatus = HostUpdateStatus.Installed;
                host.UpdateFinishedAtUtc = now;
                host.AgentVersion = to;
                host.UpdateAllowNoRollback = false; // разово
            }
        }
        else if (string.Equals(status, "RolledBack", StringComparison.OrdinalIgnoreCase))
        {
            host.UpdateStatus = HostUpdateStatus.RolledBack;
            host.UpdateFinishedAtUtc = now;
            host.UpdateAllowNoRollback = false;
        }
        else
        {
            host.UpdateStatus = HostUpdateStatus.Failed;
            host.UpdateFinishedAtUtc = now;
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                "agent",
                AuditActions.HostUpdateResult,
                host.Id.ToString("D"),
                after: $"{status}/{reason}: {request.FromVersion} → {request.ToVersion}",
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public static string ReasonRu(string? code) => code switch
    {
        null or "" => "",
        "NoRollbackPackage" => "Нет пакета для отката",
        "DownloadFailed" => "Не удалось скачать пакет",
        "HashMismatch" => "Хэш пакета не совпал",
        "DiskSpace" => "Недостаточно места на диске",
        "InstallFailed" => "Установка не удалась",
        "NoContact" => "Новая версия не вышла на связь — выполнен откат",
        "NotOnline" => "Хост не на связи",
        "UnsafePath" => "Небезопасный путь данных",
        "InvalidRequest" => "Некорректный запрос обновления",
        "Cancelled" => "Отменено",
        "TimedOut" => "Истекло время",
        "VersionMismatch" => "Версия не совпала с целевой",
        _ => code,
    };

    /// <summary>Разделитель краткой русской причины и сырого хвоста лога в UpdateDetail.</summary>
    public const string DetailRawSeparator = "\n---\n";

    /// <summary>Краткая причина для UI (без сырого лога).</summary>
    public static string ShortReason(string? reasonCode, string? detail)
    {
        var (summary, _) = SplitDetail(detail);
        if (!string.IsNullOrWhiteSpace(summary))
        {
            return summary.Trim();
        }

        return ReasonRu(reasonCode);
    }

    /// <summary>Сырой хвост после разделителя — для раскрывашки «Подробности».</summary>
    public static string? RawDetail(string? detail)
    {
        var (_, raw) = SplitDetail(detail);
        return string.IsNullOrWhiteSpace(raw) ? null : raw.Trim();
    }

    public static (string Summary, string? Raw) SplitDetail(string? detail)
    {
        if (string.IsNullOrEmpty(detail))
        {
            return ("", null);
        }

        var idx = detail.IndexOf(DetailRawSeparator, StringComparison.Ordinal);
        if (idx >= 0)
        {
            return (detail[..idx].Trim(), detail[(idx + DetailRawSeparator.Length)..].Trim());
        }

        // старые отчёты: только сырой лог
        if (detail.StartsWith("guard.done", StringComparison.OrdinalIgnoreCase)
            || detail.Contains("[guard.log]", StringComparison.OrdinalIgnoreCase)
            || detail.Contains("[install.log]", StringComparison.OrdinalIgnoreCase))
        {
            return ("", detail);
        }

        return (detail.Trim(), null);
    }

    /// <summary>Обрезка detail до MaxDetailBytes за один проход (UTF-8), без посимвольного цикла.</summary>
    public static string? TruncateDetail(string? detail)
    {
        if (string.IsNullOrEmpty(detail))
        {
            return detail;
        }

        var encoding = Encoding.UTF8;
        if (encoding.GetByteCount(detail) <= MaxDetailBytes)
        {
            return detail;
        }

        var bytes = new byte[MaxDetailBytes];
        encoding.GetEncoder().Convert(
            detail.AsSpan(),
            bytes.AsSpan(),
            flush: true,
            out var charsUsed,
            out _,
            out _);
        return detail[..charsUsed];
    }

    private static string? Truncate(string? v, int max) =>
        string.IsNullOrEmpty(v) ? v : v.Length <= max ? v : v[..max];
}
