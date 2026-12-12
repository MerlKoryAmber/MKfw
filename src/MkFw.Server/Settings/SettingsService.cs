using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Settings;

public sealed class SettingsService(MkFwDbContext db, IAuditService audit) : ISettingsService
{
    public async Task<string> GetStringAsync(string key, CancellationToken cancellationToken = default)
    {
        var definition = SettingRegistry.GetRequired(key);
        var row = await db.Settings.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Key == key, cancellationToken)
            .ConfigureAwait(false);
        return row?.Value ?? definition.DefaultValue;
    }

    public async Task<int> GetIntAsync(string key, CancellationToken cancellationToken = default)
    {
        var raw = await GetStringAsync(key, cancellationToken).ConfigureAwait(false);
        if (!int.TryParse(raw, out var value))
        {
            throw new InvalidOperationException($"Настройка «{key}» должна быть целым числом, получено: {raw}");
        }

        return value;
    }

    public async Task<bool> GetBoolAsync(string key, CancellationToken cancellationToken = default)
    {
        var raw = await GetStringAsync(key, cancellationToken).ConfigureAwait(false);
        if (!bool.TryParse(raw, out var value))
        {
            throw new InvalidOperationException($"Настройка «{key}» должна быть true/false, получено: {raw}");
        }

        return value;
    }

    public async Task SetAsync(
        string key,
        string value,
        string updatedBy,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, updatedBy, actorRole, cancellationToken).ConfigureAwait(false);
        var definition = SettingRegistry.GetRequired(key);
        Validate(definition, value);

        var before = await GetStringAsync(key, cancellationToken).ConfigureAwait(false);
        var row = await db.Settings.FirstOrDefaultAsync(x => x.Key == key, cancellationToken).ConfigureAwait(false);
        if (row is null)
        {
            row = new Setting
            {
                Key = key,
                Value = value,
                UpdatedAtUtc = DateTimeOffset.UtcNow,
                UpdatedBy = updatedBy,
            };
            db.Settings.Add(row);
        }
        else
        {
            row.Value = value;
            row.UpdatedAtUtc = DateTimeOffset.UtcNow;
            row.UpdatedBy = updatedBy;
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        if (!string.Equals(before, value, StringComparison.Ordinal))
        {
            await audit.WriteAsync(updatedBy, AuditActions.SettingChange, key, before: before, after: value, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public async Task ResetToDefaultAsync(
        string key,
        string updatedBy,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        var definition = SettingRegistry.GetRequired(key);
        await SetAsync(key, definition.DefaultValue, updatedBy, actorRole, cancellationToken).ConfigureAwait(false);
    }

    internal static void Validate(SettingDefinition definition, string value)
    {
        switch (definition.ValueType)
        {
            case SettingValueType.Integer:
                if (!int.TryParse(value, out var intValue))
                {
                    throw new ArgumentOutOfRangeException(nameof(value),
                        $"Настройка «{definition.DisplayNameRu}» должна быть целым числом.");
                }

                if (definition.Min is not null && intValue < definition.Min)
                {
                    throw new ArgumentOutOfRangeException(nameof(value),
                        $"Настройка «{definition.DisplayNameRu}»: минимум {definition.Min}{FormatUnit(definition)}.");
                }

                if (definition.Max is not null && intValue > definition.Max)
                {
                    throw new ArgumentOutOfRangeException(nameof(value),
                        $"Настройка «{definition.DisplayNameRu}»: максимум {definition.Max}{FormatUnit(definition)}.");
                }

                break;

            case SettingValueType.Boolean:
                if (!bool.TryParse(value, out _))
                {
                    throw new ArgumentOutOfRangeException(nameof(value),
                        $"Настройка «{definition.DisplayNameRu}» должна быть true/false.");
                }

                break;

            case SettingValueType.String:
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(definition), definition.ValueType, null);
        }
    }

    private static string FormatUnit(SettingDefinition definition) =>
        string.IsNullOrEmpty(definition.UnitRu) ? string.Empty : $" {definition.UnitRu}";
}
