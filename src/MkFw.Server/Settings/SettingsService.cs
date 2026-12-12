using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Settings;

public sealed class SettingsService(MkFwDbContext db) : ISettingsService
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

    public async Task SetAsync(string key, string value, string updatedBy, CancellationToken cancellationToken = default)
    {
        var definition = SettingRegistry.GetRequired(key);
        Validate(definition, value);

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
