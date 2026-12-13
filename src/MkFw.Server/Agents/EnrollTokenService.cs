using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Agents;

public sealed class EnrollTokenService(
    MkFwDbContext db,
    IAuditService audit,
    IEnrollTokenProtector protector,
    AgentEnrollPackageService packages)
{
    public async Task<(EnrollToken Entity, string RawToken)> CreateAsync(
        string actorLogin,
        UserRole actorRole,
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
        var uses = maxUses is null or < 1 ? 0 : maxUses.Value;
        var expires = validDays is null or < 1
            ? EnrollTokenRules.PerpetualExpiresUtc
            : now.AddDays(validDays.Value);

        var raw = TokenHash.CreateRawToken();
        var entity = new EnrollToken
        {
            Id = Guid.NewGuid(),
            Kind = EnrollTokenKind.Group,
            TokenHash = TokenHash.Sha256Hex(raw),
            TokenProtected = protector.Protect(raw),
            Name = name.Trim(),
            CreatedBy = actorLogin.Trim(),
            CreatedAtUtc = now,
            ExpiresAtUtc = expires,
            MaxUses = uses,
            UsedCount = 0,
        };
        db.EnrollTokens.Add(entity);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        var usesLabel = uses == 0 ? "без лимита" : uses.ToString();
        var expLabel = validDays is null or < 1 ? "бессрочно" : expires.ToString("O");
        await audit.WriteAsync(
                actorLogin,
                AuditActions.EnrollTokenCreate,
                entity.Id.ToString("D"),
                after: $"name={entity.Name}; maxUses={usesLabel}; expires={expLabel}",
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
        packages.PurgeTokenFiles(token.Id);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.EnrollTokenRevoke,
                token.Id.ToString("D"),
                after: token.Name,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<EnrollToken?> GetAsync(Guid tokenId, CancellationToken cancellationToken = default) =>
        await db.EnrollTokens.AsNoTracking()
            .FirstOrDefaultAsync(t => t.Id == tokenId, cancellationToken)
            .ConfigureAwait(false);

    public async Task<IReadOnlyList<EnrollToken>> ListActiveAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        return await db.EnrollTokens.AsNoTracking()
            .Where(t => t.RevokedAtUtc == null && t.ExpiresAtUtc > now && (t.MaxUses == 0 || t.UsedCount < t.MaxUses))
            .OrderByDescending(t => t.CreatedAtUtc)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
    }
}