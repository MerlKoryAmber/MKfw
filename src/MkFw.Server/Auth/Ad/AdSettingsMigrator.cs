using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Auth.Ad;

/// <summary>Одноразовая миграция настроек AD: ad.server → ad.servers; удаление ad.user_filter.</summary>
public static class AdSettingsMigrator
{
    public const string LegacyAdServerKey = "ad.server";
    public const string LegacyAdUserFilterKey = "ad.user_filter";

    public static async Task MigrateAsync(MkFwDbContext db, CancellationToken cancellationToken = default)
    {
        var legacyServer = await db.Settings.FirstOrDefaultAsync(x => x.Key == LegacyAdServerKey, cancellationToken)
            .ConfigureAwait(false);
        var serversRow = await db.Settings.FirstOrDefaultAsync(x => x.Key == SettingRegistry.AdServersKey, cancellationToken)
            .ConfigureAwait(false);

        if (legacyServer is not null && !string.IsNullOrWhiteSpace(legacyServer.Value))
        {
            if (serversRow is null || string.IsNullOrWhiteSpace(serversRow.Value))
            {
                if (serversRow is null)
                {
                    db.Settings.Add(new Setting
                    {
                        Key = SettingRegistry.AdServersKey,
                        Value = legacyServer.Value.Trim(),
                        UpdatedAtUtc = DateTimeOffset.UtcNow,
                        UpdatedBy = "migrator",
                    });
                }
                else
                {
                    serversRow.Value = legacyServer.Value.Trim();
                    serversRow.UpdatedAtUtc = DateTimeOffset.UtcNow;
                    serversRow.UpdatedBy = "migrator";
                }
            }

            db.Settings.Remove(legacyServer);
        }

        var legacyFilter = await db.Settings.FirstOrDefaultAsync(x => x.Key == LegacyAdUserFilterKey, cancellationToken)
            .ConfigureAwait(false);
        if (legacyFilter is not null)
        {
            db.Settings.Remove(legacyFilter);
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}
