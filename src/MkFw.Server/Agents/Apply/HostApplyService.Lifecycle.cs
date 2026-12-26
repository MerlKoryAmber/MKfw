using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;
public sealed partial class HostApplyService
{
    public async Task<long> RequestApplyAsync(
        Guid hostId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default,
        Func<long, string>? auditAfterFactory = null)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ApplyRequest, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        if (cfg.Mode != HostMode.Enforce)
        {
            throw new InvalidOperationException("Сначала включите режим «Применять».");
        }

        return await RequestApplyCoreAsync(host, actorLogin, ct, auditAfterFactory).ConfigureAwait(false);
    }

    private async Task<long> RequestApplyCoreAsync(
        HostEntity host,
        string actorLogin,
        CancellationToken ct,
        Func<long, string>? auditAfterFactory = null)
    {
        var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        if (host.OsFamily == OsFamily.Windows
            && cfg.InboundDefault == InboundDefault.AsIs
            && await settings.GetStringAsync(SettingRegistry.ApplyWindowsAsIsKey, ct).ConfigureAwait(false)
            == WindowsAsIsBehavior.Require)
        {
            throw new InvalidOperationException(
                "Для Windows выберите «Входящие по умолчанию»: запретить из своей подсети или отовсюду. " +
                "Вариант «Как есть» запрещён в «Настройки → Применение».");
        }

        var own = await GetOwnSubnetsAsync(host.Id, ct).ConfigureAwait(false);
        var input = await BuildCompileInputAsync(host, cfg, own, ct).ConfigureAwait(false);
        var compiled = DesiredStateCompiler.Compile(input);
        if (!compiled.Ok)
        {
            throw new InvalidOperationException(compiled.ErrorRu ?? "Компиляция отклонена.");
        }

        var window = await settings.GetIntAsync(SettingRegistry.ApplyConfirmWindowSecondsKey, ct)
            .ConfigureAwait(false);
        host.DesiredVersion += 1;
        host.DesiredHash = compiled.Hash;
        host.ApplyStatus = ApplyStatus.Pending;
        host.ApplyError = null;
        host.RestoreRequestId = null; // новый набор заменит прежний целиком

        var rulesJson = JsonSerializer.Serialize(compiled.Rules, JsonOptions);
        // набор могли удалить или заменить в другой сессии: читать из базы, а не из памяти контекста
        foreach (var stale in db.ChangeTracker.Entries<HostDesiredState>().Where(e => e.Entity.HostId == host.Id).ToList())
        {
            stale.State = EntityState.Detached;
        }

        var existing = await db.HostDesiredStates.FirstOrDefaultAsync(d => d.HostId == host.Id, ct)
            .ConfigureAwait(false);
        if (existing is null)
        {
            db.HostDesiredStates.Add(new HostDesiredState
            {
                HostId = host.Id,
                Version = host.DesiredVersion,
                Hash = compiled.Hash,
                RulesJson = rulesJson,
                ConfirmWindowSeconds = window,
                CreatedAtUtc = DateTimeOffset.UtcNow,
            });
        }
        else
        {
            existing.Version = host.DesiredVersion;
            existing.Hash = compiled.Hash;
            existing.RulesJson = rulesJson;
            existing.ConfirmWindowSeconds = window;
            existing.CreatedAtUtc = DateTimeOffset.UtcNow;
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        var after = auditAfterFactory?.Invoke(host.DesiredVersion)
                    ?? AuditDisplay.ApplyRequestedRu(host.DesiredVersion, compiled.Rules.Count);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostApplyRequested,
                host.Id.ToString("D"),
                after: after,
                cancellationToken: ct)
            .ConfigureAwait(false);
        return host.DesiredVersion;
    }

    /// <summary>Только при ApplyStatus=Pending — замороженный набор, без перекомпиляции.</summary>
    public async Task<DesiredStateDto?> GetDesiredAsync(Guid hostId, CancellationToken ct = default)
    {
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId, ct)
            .ConfigureAwait(false);
        if (host is null || host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        HostApprovalGate.EnsureApprovedForAgentOps(host);
        if (host.DesiredVersion <= 0)
        {
            return null;
        }

        var cfgMode = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        if (cfgMode.Mode != HostMode.Enforce)
        {
            return null;
        }

        if (host.ApplyStatus != ApplyStatus.Pending)
        {
            return null;
        }

        var frozen = await db.HostDesiredStates.AsNoTracking()
            .FirstOrDefaultAsync(d => d.HostId == hostId, ct)
            .ConfigureAwait(false);
        if (frozen is null || frozen.Version != host.DesiredVersion)
        {
            return null;
        }

        List<CompiledFirewallRule>? rules;
        try
        {
            rules = JsonSerializer.Deserialize<List<CompiledFirewallRule>>(frozen.RulesJson, JsonOptions);
        }
        catch
        {
            return null;
        }

        if (rules is null)
        {
            return null;
        }

        return new DesiredStateDto
        {
            SchemaVersion = 2,
            Version = frozen.Version,
            Hash = frozen.Hash,
            ConfirmWindowSeconds = frozen.ConfirmWindowSeconds,
            Rules = rules,
        };
    }

    public async Task AcceptApplyResultAsync(
        Guid hostId,
        ApplyResultRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, ct).ConfigureAwait(false);
        if (host is null || host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        HostApprovalGate.EnsureApprovedForAgentOps(host);

        var status = request.Status?.Trim() ?? string.Empty;

        // Снятие правил: при PendingClear — независимо от version. Список HostRule в БД не трогаем.
        if (string.Equals(status, nameof(ApplyResultStatus.Cleared), StringComparison.OrdinalIgnoreCase))
        {
            if (host.ApplyStatus != ApplyStatus.PendingClear)
            {
                await audit.WriteAsync(
                        "agent",
                        AuditActions.HostApplyResultStale,
                        hostId.ToString("D"),
                        after: $"Снятие не ожидалось (версия {request.Version})",
                        cancellationToken: ct)
                    .ConfigureAwait(false);
                return;
            }

            host.Mode = HostMode.MonitorOnly;
            host.ApplyStatus = ApplyStatus.Cleared;
            host.ApplyError = null;
            host.DesiredVersion = 0;
            host.DesiredHash = null;
            host.AppliedVersion = 0;
            ResetDrift(host, DriftState.None);
            var frozen = await db.HostDesiredStates.FirstOrDefaultAsync(d => d.HostId == hostId, ct)
                .ConfigureAwait(false);
            if (frozen is not null)
            {
                db.HostDesiredStates.Remove(frozen);
            }

            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await audit.WriteAsync(
                    "agent",
                    AuditActions.HostApplyResult,
                    hostId.ToString("D"),
                    after: "Снято",
                    cancellationToken: ct)
                .ConfigureAwait(false);
            return;
        }

        if (request.Version != host.DesiredVersion)
        {
            await audit.WriteAsync(
                    "agent",
                    AuditActions.HostApplyResultStale,
                    hostId.ToString("D"),
                    after: $"Версия {request.Version} устарела (желаемая {host.DesiredVersion})",
                    cancellationToken: ct)
                .ConfigureAwait(false);
            return;
        }

        var (oldStatus, oldError) = (host.ApplyStatus, host.ApplyError);
        host.ApplyError = Truncate(request.Error, 1024);
        if (host.ApplyStatus == ApplyStatus.PendingClear)
        {
            // снятие ещё не сделано: поручение остаётся, агент повторит на следующем опросе
        }
        else if (string.Equals(status, nameof(ApplyResultStatus.Applied), StringComparison.OrdinalIgnoreCase))
        {
            host.AppliedVersion = request.Version;
            host.ApplyStatus = ApplyStatus.Applied;
            host.ApplyError = null;
            if (oldStatus != ApplyStatus.Applied)
            {
                ResetDrift(host, DriftState.Ok);
            }
        }
        else if (string.Equals(status, nameof(ApplyResultStatus.Rejected), StringComparison.OrdinalIgnoreCase))
        {
            host.ApplyStatus = ApplyStatus.Rejected;
        }
        else if (string.Equals(status, nameof(ApplyResultStatus.RolledBack), StringComparison.OrdinalIgnoreCase))
        {
            host.ApplyStatus = ApplyStatus.RolledBack;
        }

        if ((oldStatus, oldError) == (host.ApplyStatus, host.ApplyError))
        {
            return; // повтор того же итога (например, после перезапуска агента)
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                "agent",
                AuditActions.HostApplyResult,
                hostId.ToString("D"),
                after: AuditDisplay.ApplyResultRu(status, request.Version, request.Error),
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task AcceptConfirmAsync(Guid hostId, ConfirmRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId, ct)
            .ConfigureAwait(false);
        if (host is null || host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        HostApprovalGate.EnsureApprovedForAgentOps(host);

        if (request.Version != host.DesiredVersion
            || !string.Equals(request.Hash, host.DesiredHash, StringComparison.OrdinalIgnoreCase))
        {
            throw new AgentProtocolException("Версия или хэш не совпадают.")
            {
                StatusCode = StatusCodes.Status409Conflict,
            };
        }
    }
}

