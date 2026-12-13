using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents;

public sealed class EnrollTokenService(
    MkFwDbContext db,
    ISettingsService settings,
    IAuditService audit)
{
    public async Task<(EnrollToken Entity, string RawToken)> CreateAsync(
        string actorLogin,
        UserRole actorRole,
        EnrollTokenKind kind,
        string name,
        int? maxUses,
        int? validDays,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.TokensManage, cancellationToken)
            .ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Укажите название токена.");
        }

        var now = DateTimeOffset.UtcNow;
        int uses;
        DateTimeOffset expires;
        if (kind == EnrollTokenKind.Single)
        {
            uses = 1;
            var ttlMin = await settings.GetIntAsync(SettingRegistry.AgentEnrollTokenTtlMinutesKey, cancellationToken)
                .ConfigureAwait(false);
            expires = now.AddMinutes(ttlMin);
        }
        else
        {
            if (maxUses is null or < 1)
            {
                throw new ArgumentException("Для группового токена укажите число хостов (≥ 1).");
            }

            var maxDays = await settings.GetIntAsync(SettingRegistry.AgentEnrollGroupTokenMaxDaysKey, cancellationToken)
                .ConfigureAwait(false);
            var days = validDays ?? maxDays;
            if (days < 1 || days > maxDays)
            {
                throw new ArgumentException($"Срок группового токена: от 1 до {maxDays} дн.");
            }

            uses = maxUses.Value;
            expires = now.AddDays(days);
        }

        var raw = TokenHash.CreateRawToken();
        var entity = new EnrollToken
        {
            Id = Guid.NewGuid(),
            Kind = kind,
            TokenHash = TokenHash.Sha256Hex(raw),
            Name = name.Trim(),
            CreatedBy = actorLogin.Trim(),
            CreatedAtUtc = now,
            ExpiresAtUtc = expires,
            MaxUses = uses,
            UsedCount = 0,
        };
        db.EnrollTokens.Add(entity);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        await audit.WriteAsync(
                actorLogin,
                AuditActions.EnrollTokenCreate,
                entity.Id.ToString("D"),
                after: $"{kind}; name={entity.Name}; maxUses={entity.MaxUses}; expires={expires:O}",
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return (entity, raw);
    }

    public async Task RevokeAsync(
        Guid tokenId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.TokensManage, cancellationToken)
            .ConfigureAwait(false);

        var token = await db.EnrollTokens.FirstOrDefaultAsync(t => t.Id == tokenId, cancellationToken)
            .ConfigureAwait(false);
        if (token is null)
        {
            throw new InvalidOperationException("Токен не найден.");
        }

        if (token.RevokedAtUtc is not null)
        {
            return;
        }

        token.RevokedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.EnrollTokenRevoke,
                token.Id.ToString("D"),
                after: token.Name,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<EnrollToken>> ListActiveAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        return await db.EnrollTokens.AsNoTracking()
            .Where(t => t.RevokedAtUtc == null && t.ExpiresAtUtc >= now && t.UsedCount < t.MaxUses)
            .OrderByDescending(t => t.CreatedAtUtc)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
    }
}
