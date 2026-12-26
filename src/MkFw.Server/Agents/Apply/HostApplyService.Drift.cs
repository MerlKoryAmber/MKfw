using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

/// <summary>Отличия на хосте для карточки: описания готовы к показу.</summary>
public sealed record DriftDetails(
    IReadOnlyList<string> Missing, int MissingCount, IReadOnlyList<string> Extra, int ExtraCount, string? Note, string? Error);

/// <summary>Расхождения правил на хосте (ADR-0009).</summary>
public sealed partial class HostApplyService
{
    public async Task AcceptDriftAsync(Guid hostId, DriftReportRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        AgentInputLimits.EnsureDrift(request);
        if (!Enum.TryParse<DriftState>(request.State, out var state) || !Enum.IsDefined(state) || state == DriftState.None)
        {
            throw new AgentProtocolException("Неизвестное состояние правил.");
        }

        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, ct).ConfigureAwait(false);
        if (host is null || host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        HostApprovalGate.EnsureApprovedForAgentOps(host);

        if (state == DriftState.NoSet && host.AppliedVersion == 0)
        {
            state = DriftState.None; // ничего и не применяли
        }

        var lost = state == DriftState.NoSet && host.DriftState != DriftState.NoSet;
        host.DriftState = state;
        host.DriftSinceUtc = state == DriftState.Drift ? NotFuture(request.SinceUtc) : null;
        host.DriftJson = state is DriftState.Drift or DriftState.Error
            ? JsonSerializer.Serialize(
                new DriftDetails(
                    Describe(request.Missing), request.MissingCount, Describe(request.Extra), request.ExtraCount,
                    ClipOrNull(request.Note), ClipOrNull(request.Error)),
                JsonOptions)
            : null;
        if (request.RestoreRequestId is not null && request.RestoreRequestId == host.RestoreRequestId)
        {
            host.RestoreRequestId = null;
        }

        // состояние и журнал — вместе: иначе обрыв посередине дал бы повтор событий
        await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        if (lost)
        {
            await WriteAsync("Набора правил на хосте нет, хотя он применялся. Нажмите «Применить».").ConfigureAwait(false);
        }

        foreach (var e in request.Events)
        {
            await WriteAsync(AuditDisplay.DriftEventRu(e, NotFuture(e.FirstAtUtc)!.Value, NotFuture(e.LastAtUtc)!.Value))
                .ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);

        Task WriteAsync(string text) => audit.WriteAsync(
            "agent", AuditActions.HostDriftEvent, hostId.ToString("D"), after: text, cancellationToken: ct);

        static string? ClipOrNull(string? text) => text is null ? null : DriftText.Clip(text, 1000);

        // часы хоста могут спешить: время события — не позже получения
        static DateTimeOffset? NotFuture(DateTimeOffset? at) => at > DateTimeOffset.UtcNow ? DateTimeOffset.UtcNow : at;

        static List<string> Describe(IReadOnlyList<FirewallRuleDto> rules) =>
            rules.Select(DriftText.RuleRu).ToList();
    }

    /// <summary>«Вернуть»: агент поставит последний применённый набор на следующем опросе.</summary>
    public async Task RequestRestoreAsync(Guid hostId, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ApplyRequest, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        if (cfg.Mode != HostMode.Enforce)
        {
            throw new InvalidOperationException("Хост в режиме «Только наблюдение» — возвращать правила нельзя.");
        }

        if (host.ApplyStatus == ApplyStatus.Pending)
        {
            throw new InvalidOperationException("Хост уже ждёт применения нового набора.");
        }

        if (host.DriftState != DriftState.Drift)
        {
            throw new InvalidOperationException("Расхождения нет — возвращать нечего.");
        }

        if (host.RestoreRequestId is not null)
        {
            return;
        }

        host.RestoreRequestId = Guid.NewGuid();
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostDriftRestoreRequested,
                hostId.ToString("D"),
                after: $"Вернуть набор версии {host.AppliedVersion}",
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    /// <summary>Поведение при расхождении для хоста; null — как в группе / общих.</summary>
    public async Task SetDriftActionsAsync(
        Guid hostId,
        DriftAction? action,
        DriftOfflineAction? offlineAction,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        if (host.DriftAction == action && host.DriftOfflineAction == offlineAction)
        {
            return;
        }

        var before = Text(host);
        (host.DriftAction, host.DriftOfflineAction) = (action, offlineAction);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostDriftActionChange,
                hostId.ToString("D"),
                before: before,
                after: Text(host),
                cancellationToken: ct)
            .ConfigureAwait(false);

        static string Text(HostEntity h) =>
            $"{DriftText.ActionRu(h.DriftAction)}; без связи: {DriftText.OfflineRu(h.DriftOfflineAction)}";
    }

    private static void ResetDrift(HostEntity host, DriftState state)
    {
        host.DriftState = state;
        host.DriftSinceUtc = null;
        host.DriftJson = null;
        host.RestoreRequestId = null;
    }
}

public static partial class DriftText
{
    /// <summary>Правило из отчёта агента одной строкой: одинаково для nft и WFP.</summary>
    public static string RuleRu(FirewallRuleDto r)
    {
        var extra = r.Extra ?? "";
        var nft = r.ProfileOrZone == "mkfw";
        var what = nft
            ? NftKind().Match(extra).Groups[1].Value switch
            {
                "base:lo" => "сам хост",
                "base:est" => "ответы на исходящие",
                "server" => "сервер управления",
                "management" => "адреса управления",
                "inbound-default" => "входящие по умолчанию",
                "host" => null,
                _ => "добавлено не MK FW",
            }
            : r.Name;
        var parts = new List<string> { r.Action switch { "Allow" => "Разрешить", "Block" or "Reject" => "Запретить", _ => "Правило" } };
        if (r.Protocol == "Any") parts.Add("всё");
        else if (!string.IsNullOrWhiteSpace(r.Protocol)) parts.Add(Clip(r.Protocol, 20));
        if (!string.IsNullOrWhiteSpace(r.LocalPorts)) parts.Add(Clip(r.LocalPorts, 220));
        if (r.RemoteAddresses == "::/0") parts.Add("по IPv6");
        else if (r.RemoteAddresses is { Length: > 0 } remote && remote != "0.0.0.0/0") parts.Add("из " + Clip(remote, 100));
        if (nft && r.Name?.EndsWith("/prerouting", StringComparison.Ordinal) == true) parts.Add("к контейнерам");
        return string.Join(' ', parts) + (string.IsNullOrWhiteSpace(what) ? "" : $" ({Clip(what, 200)})");
    }

    /// <summary>Длинное поле агента укорачиваем, а не отвергаем отчёт: иначе панель не узнала бы о самом расхождении.</summary>
    internal static string Clip(string text, int max) => text.Length <= max ? text : text[..max] + "…";

    [GeneratedRegex("^mkfw:(base:\\w+|[\\w-]+)")]
    private static partial Regex NftKind();

    public static string ActionRu(DriftAction? a) => a switch
    {
        DriftAction.Mark => "только отметить",
        DriftAction.Restore => "возвращать сразу",
        _ => "как в группе / общих",
    };

    public static string OfflineRu(DriftOfflineAction? a) => a switch
    {
        DriftOfflineAction.Same => "как при связи",
        DriftOfflineAction.Mark => "только запомнить",
        DriftOfflineAction.Restore => "возвращать сразу",
        _ => "как в группе / общих",
    };
}
