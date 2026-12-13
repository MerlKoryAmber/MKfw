using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents;

public sealed class AgentUpdateResultService(MkFwDbContext db, IAuditService audit)
{
    public const int MaxDetailBytes = 2048;

    private static readonly HashSet<string> AllowedStatuses = new(StringComparer.OrdinalIgnoreCase)
    {
        "Started", "Installed", "RolledBack", "Failed",
    };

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

        host.UpdateReason = reason;
        host.UpdateDetail = detail;

        if (string.Equals(status, "Started", StringComparison.OrdinalIgnoreCase))
        {
            host.UpdateStatus = HostUpdateStatus.Started;
        }
        else if (string.Equals(status, "Installed", StringComparison.OrdinalIgnoreCase))
        {
            host.UpdateStatus = HostUpdateStatus.Installed;
            host.UpdateFinishedAtUtc = now;
            if (AgentVersion.IsValid(request.ToVersion))
            {
                host.AgentVersion = request.ToVersion.Trim();
            }
        }
        else if (string.Equals(status, "RolledBack", StringComparison.OrdinalIgnoreCase))
        {
            host.UpdateStatus = HostUpdateStatus.RolledBack;
            host.UpdateFinishedAtUtc = now;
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
        "NotOnline" => "Хост не на связи",
        "UnsafePath" => "Небезопасный путь данных",
        "InvalidRequest" => "Некорректный запрос обновления",
        _ => code,
    };

    private static string? TruncateDetail(string? detail)
    {
        if (string.IsNullOrEmpty(detail))
        {
            return detail;
        }

        var bytes = System.Text.Encoding.UTF8.GetByteCount(detail);
        if (bytes <= MaxDetailBytes)
        {
            return detail;
        }

        // грубо обрезать по символам
        var s = detail;
        while (System.Text.Encoding.UTF8.GetByteCount(s) > MaxDetailBytes && s.Length > 0)
        {
            s = s[..^1];
        }

        return s;
    }

    private static string? Truncate(string? v, int max) =>
        string.IsNullOrEmpty(v) ? v : v.Length <= max ? v : v[..max];
}
