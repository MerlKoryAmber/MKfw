using MkFw.Contracts.Agent;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Agents;

/// <summary>Сборка AgentUpdate для ответа poll по открытому запросу на хосте.</summary>
public static class AgentUpdatePollBuilder
{
    public static async Task<AgentUpdateDto?> TryBuildAsync(
        Data.Entities.Host host,
        AgentUpdatePackageService packages,
        ISettingsService settings,
        CancellationToken ct)
    {
        if (host.UpdateRequestId is null
            || string.IsNullOrWhiteSpace(host.UpdateTargetVersion)
            || host.UpdateStatus is HostUpdateStatus.Installed
                or HostUpdateStatus.RolledBack
                or HostUpdateStatus.Failed)
        {
            return null;
        }

        // уже на целевой версии — poll отдаст успех через probe; поручение не шлём
        if (string.Equals(host.AgentVersion, host.UpdateTargetVersion, StringComparison.Ordinal)
            && host.UpdateStatus is HostUpdateStatus.Pending or HostUpdateStatus.Started)
        {
            return null;
        }

        var format = host.PackageFormat;
        if (!AgentVersion.IsPackageFormat(format))
        {
            return null;
        }

        var target = host.UpdateTargetVersion!;
        if (!packages.TryResolve(target, format!, out _, out var sha, out var size))
        {
            return null;
        }

        string? rollbackVersion = null;
        string? rollbackSha = null;
        long? rollbackSize = null;
        string? rollbackUrl = null;
        var current = host.AgentVersion;
        if (AgentVersion.IsValid(current)
            && AgentVersion.IsLessThan(current, target)
            && packages.TryResolve(current, format!, out _, out var rSha, out var rSize))
        {
            rollbackVersion = current;
            rollbackSha = rSha;
            rollbackSize = rSize;
            rollbackUrl = AgentUpdatePackageService.RelativeUrl(current, format!);
        }

        var guard = await settings.GetIntAsync(SettingRegistry.AgentUpdateGuardMinutesKey, ct)
            .ConfigureAwait(false);

        return new AgentUpdateDto
        {
            RequestId = host.UpdateRequestId.Value,
            Version = target,
            Format = format!,
            Sha256 = sha,
            Size = size,
            Url = AgentUpdatePackageService.RelativeUrl(target, format!),
            RollbackVersion = rollbackVersion,
            RollbackSha256 = rollbackSha,
            RollbackSize = rollbackSize,
            RollbackUrl = rollbackUrl,
            AllowNoRollback = host.UpdateAllowNoRollback,
            GuardMinutes = guard,
        };
    }
}
