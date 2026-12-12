using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Data;

namespace MkFw.Server.Agents;

/// <summary>
/// Признак клона ВМ: после перерегистрации хоста кто-то продолжает приходить со старым, заменённым
/// сертификатом (вторая копия машины с тем же ID ОС). Легальная переустановка этого не делает —
/// старый процесс агента останавливается до регистрации нового.
/// </summary>
public sealed class CloneDetector(MkFwDbContext db, IAuditService audit)
{
    public async Task CheckSupersededAsync(string thumbprint, string? sourceIp, CancellationToken ct)
    {
        var cert = await db.AgentCertificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.Thumbprint == thumbprint, ct)
            .ConfigureAwait(false);
        if (cert?.RevokedAtUtc is null)
        {
            return;
        }

        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == cert.HostId, ct).ConfigureAwait(false);
        if (host is null || host.IsRevoked || host.DuplicateSuspected)
        {
            return; // отозванный хост — обычный 403; уже помечен — не дублируем запись в журнале
        }

        var newer = await db.AgentCertificates.AsNoTracking()
            .AnyAsync(c => c.HostId == host.Id && c.IssuedAtUtc > cert.IssuedAtUtc && c.RevokedAtUtc == null, ct)
            .ConfigureAwait(false);
        if (!newer)
        {
            return;
        }

        host.DuplicateSuspected = true;
        await audit.WriteAsync("agent", AuditActions.HostDuplicateSuspected, host.Id.ToString("D"),
                after: $"запрос с заменённым сертификатом; hostname={host.Hostname}",
                sourceIp: sourceIp, cancellationToken: ct)
            .ConfigureAwait(false);
    }
}
