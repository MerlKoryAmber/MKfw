using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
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
        await ValidateAgentCertWindowAsync(key, value, cancellationToken).ConfigureAwait(false);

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
                    throw new ArgumentOutOfRangeException(null,
                        $"Настройка «{definition.DisplayNameRu}» должна быть целым числом.");
                }

                if (definition.Min is not null && intValue < definition.Min)
                {
                    throw new ArgumentOutOfRangeException(null,
                        $"Настройка «{definition.DisplayNameRu}»: минимум {definition.Min}{FormatUnit(definition)}.");
                }

                if (definition.Max is not null && intValue > definition.Max)
                {
                    throw new ArgumentOutOfRangeException(null,
                        $"Настройка «{definition.DisplayNameRu}»: максимум {definition.Max}{FormatUnit(definition)}.");
                }

                break;

            case SettingValueType.Boolean:
                if (!bool.TryParse(value, out _))
                {
                    throw new ArgumentOutOfRangeException(null,
                        $"Настройка «{definition.DisplayNameRu}» должна быть true/false.");
                }

                break;

            case SettingValueType.String:
                // адрес для агентов вставляется в команды установки — только хост[:порт] (аудит 1b M1)
                if (definition.Key == SettingRegistry.AgentPublicAddressKey
                    && !string.IsNullOrWhiteSpace(value)
                    && !AgentServerAddress.IsValid(value))
                {
                    throw new ArgumentOutOfRangeException(null,
                        $"Настройка «{definition.DisplayNameRu}»: имя хоста, IPv4 или [IPv6] и необязательный порт, например mkfw.example.lan:8444.");
                }

                if (definition.Key == SettingRegistry.ApplyManagementAddressesKey
                    && !CidrList.TryParse(value, out _, out var cidrErr))
                {
                    throw new ArgumentOutOfRangeException(null,
                        $"Настройка «{definition.DisplayNameRu}»: {cidrErr}");
                }

                if (definition.Key is SettingRegistry.ApplyManagementPortsKey
                    or SettingRegistry.ApplyManagementPortsWindowsKey)
                {
                    if (!PortList.TryParse(value, out var ports, out var portErr) || ports.Count == 0)
                    {
                        throw new ArgumentOutOfRangeException(null,
                            $"Настройка «{definition.DisplayNameRu}»: {portErr ?? "укажите хотя бы один порт (например 22,9090)."}");
                    }
                }

                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(definition), definition.ValueType, null);
        }
    }

    private async Task ValidateAgentCertWindowAsync(string key, string value, CancellationToken cancellationToken)
    {
        if (key is not (SettingRegistry.AgentCertLifetimeDaysKey or SettingRegistry.AgentCertRenewBeforeDaysKey))
        {
            return;
        }

        if (!int.TryParse(value, out var incoming))
        {
            return;
        }

        int lifetime;
        int renewBefore;
        if (key == SettingRegistry.AgentCertLifetimeDaysKey)
        {
            lifetime = incoming;
            renewBefore = await GetIntAsync(SettingRegistry.AgentCertRenewBeforeDaysKey, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            renewBefore = incoming;
            lifetime = await GetIntAsync(SettingRegistry.AgentCertLifetimeDaysKey, cancellationToken)
                .ConfigureAwait(false);
        }

        if (renewBefore >= lifetime)
        {
            throw new ArgumentOutOfRangeException(null,
                "«Обновлять сертификат за» должно быть меньше «Срок сертификата агента».");
        }
    }

    private static string FormatUnit(SettingDefinition definition) =>
        string.IsNullOrEmpty(definition.UnitRu) ? string.Empty : $" {definition.UnitRu}";
}
