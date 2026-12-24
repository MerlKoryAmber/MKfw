using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Settings;

public sealed class SettingsService(
    MkFwDbContext db,
    IAuditService audit,
    ISettingSecretProtector secrets) : ISettingsService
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
        await ActorGuard.RequirePermissionAsync(db, updatedBy, actorRole, PanelPermissions.SettingsEdit, cancellationToken)
            .ConfigureAwait(false);
        var definition = SettingRegistry.GetRequired(key);
        Validate(definition, value);
        await ValidateAgentCertWindowAsync(key, value, cancellationToken).ConfigureAwait(false);

        var beforeRaw = await GetStringAsync(key, cancellationToken).ConfigureAwait(false);
        var storeValue = value;
        if (definition.ValueType == SettingValueType.Secret)
        {
            if (string.IsNullOrEmpty(value))
            {
                // пустая строка при «не менять» — вызывающий код не должен так сохранять; сброс — через Reset
                storeValue = string.Empty;
            }
            else
            {
                storeValue = secrets.Protect(value);
            }
        }

        var row = await db.Settings.FirstOrDefaultAsync(x => x.Key == key, cancellationToken).ConfigureAwait(false);
        if (row is null)
        {
            row = new Setting
            {
                Key = key,
                Value = storeValue,
                UpdatedAtUtc = DateTimeOffset.UtcNow,
                UpdatedBy = updatedBy,
            };
            db.Settings.Add(row);
        }
        else
        {
            row.Value = storeValue;
            row.UpdatedAtUtc = DateTimeOffset.UtcNow;
            row.UpdatedBy = updatedBy;
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        if (definition.ValueType == SettingValueType.Secret)
        {
            var beforeSet = !string.IsNullOrEmpty(beforeRaw);
            var afterSet = !string.IsNullOrEmpty(storeValue);
            if (beforeSet != afterSet || (beforeSet && afterSet && !string.Equals(beforeRaw, storeValue, StringComparison.Ordinal)))
            {
                await audit.WriteAsync(
                        updatedBy,
                        AuditActions.SettingChange,
                        key,
                        before: beforeSet ? "задан" : "не задан",
                        after: afterSet ? "задан" : "не задан",
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        else if (!string.Equals(beforeRaw, storeValue, StringComparison.Ordinal))
        {
            await audit.WriteAsync(updatedBy, AuditActions.SettingChange, key, before: Shown(definition, beforeRaw), after: Shown(definition, storeValue), cancellationToken: cancellationToken)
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

    private static string Shown(SettingDefinition definition, string value) =>
        definition.Choices.FirstOrDefault(c => c.Value == value)?.NameRu ?? value;

    public bool IsSecretSet(string storedValue) => !string.IsNullOrEmpty(storedValue);

    internal static void Validate(SettingDefinition definition, string value)
    {
        if (definition.Choices.Count > 0 && definition.Choices.All(c => c.Value != value))
        {
            throw new ArgumentOutOfRangeException(null,
                $"Настройка «{definition.DisplayNameRu}»: выберите вариант из списка.");
        }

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

            case SettingValueType.Secret:
                // пустой — очистка; иначе любая непустая строка
                break;

            case SettingValueType.String:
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

                if (definition.Key == SettingRegistry.AdGroupRoleMapKey)
                {
                    _ = AdGroupRoleMap.Parse(value);
                }

                if (definition.Key == SettingRegistry.AdServersKey)
                {
                    if (AdLoginRules.ParseServerList(value).Count == 0 && !string.IsNullOrWhiteSpace(value))
                    {
                        throw new ArgumentOutOfRangeException(null,
                            "Укажите контроллеры домена по одному на строку (имя или IP).");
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
