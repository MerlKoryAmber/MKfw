using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Monitoring;

/// <summary>Состояние сбора на хосте: override, retention, эффективное включение.</summary>
public sealed partial class NetStatsService
{
    public async Task SetOverrideAsync(
        Guid hostId,
        NetStatsOverride value,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, cancellationToken)
            .ConfigureAwait(false);

        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        if (host is null)
        {
            throw new InvalidOperationException("Хост не найден.");
        }

        var before = host.NetStatsOverride.ToString();
        host.NetStatsOverride = value;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostNetStatsOverride,
                hostId.ToString("D"),
                before: OverrideLabelRu(before),
                after: OverrideLabelRu(value.ToString()),
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<bool> IsEffectivelyEnabledAsync(Data.Entities.Host host, CancellationToken cancellationToken)
    {
        if (host.NetStatsOverride == NetStatsOverride.Disabled)
        {
            return false;
        }

        if (host.NetStatsOverride == NetStatsOverride.Enabled)
        {
            return true;
        }

        return await settings.GetBoolAsync(SettingRegistry.NetStatsEnabledKey, cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<int> PurgeExpiredAsync(CancellationToken cancellationToken = default)
    {
        var days = await settings.GetIntAsync(SettingRegistry.NetStatsRetentionDaysKey, cancellationToken)
            .ConfigureAwait(false);
        var cutoff = DateTimeOffset.UtcNow.AddDays(-days);
        return await db.NetConnections
            .Where(c => c.LastSeenUtc < cutoff)
            .ExecuteDeleteAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    private static string OverrideLabelRu(string value) => value switch
    {
        nameof(NetStatsOverride.Inherit) or "Inherit" => "Как в настройках",
        nameof(NetStatsOverride.Enabled) or "Enabled" => "Включено",
        nameof(NetStatsOverride.Disabled) or "Disabled" => "Выключено",
        _ => value,
    };
}
