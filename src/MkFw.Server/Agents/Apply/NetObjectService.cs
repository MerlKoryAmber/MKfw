using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

public sealed class NetObjectService(MkFwDbContext db, IAuditService audit)
{
    public async Task<IReadOnlyList<NetObject>> ListAsync(NetObjectKind? kind = null, CancellationToken ct = default)
    {
        var q = db.NetObjects.AsNoTracking().AsQueryable();
        if (kind is { } k)
        {
            q = q.Where(o => o.Kind == k);
        }

        return await q.OrderBy(o => o.Name).ToListAsync(ct).ConfigureAwait(false);
    }

    public async Task<NetObject?> GetAsync(Guid id, CancellationToken ct = default) =>
        await db.NetObjects.AsNoTracking().FirstOrDefaultAsync(o => o.Id == id, ct).ConfigureAwait(false);

    public async Task<IReadOnlyList<string>> UsageAsync(Guid id, CancellationToken ct = default)
    {
        var obj = await db.NetObjects.AsNoTracking().FirstOrDefaultAsync(o => o.Id == id, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Объект не найден.");

        var usages = new List<string>();
        var policyRules = await db.PolicyRules.AsNoTracking()
            .Include(r => r.Policy)
            .Where(r => r.ServiceObjectId == id || r.AddressObjectId == id)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        foreach (var r in policyRules)
        {
            var pname = r.Policy?.Name ?? "?";
            usages.Add($"политика «{pname}», правило {r.Order}");
        }

        var hostRules = await db.HostRules.AsNoTracking()
            .Include(r => r.Host)
            .Where(r => r.ServiceObjectId == id || r.AddressObjectId == id)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        foreach (var r in hostRules)
        {
            var hname = r.Host?.Hostname ?? "?";
            usages.Add($"карточка хоста «{hname}», правило {r.Order}");
        }

        _ = obj;
        return usages;
    }

    public async Task<NetObject> CreateAsync(
        string name,
        NetObjectKind kind,
        string value,
        string? description,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ObjectsEdit, ct).ConfigureAwait(false);
        ValidateName(name);
        NetObjectValue.ValidateOrThrow(kind, value);
        if (await db.NetObjects.AnyAsync(o => o.Name == name.Trim(), ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Объект с таким именем уже есть.");
        }

        var o = new NetObject
        {
            Id = Guid.NewGuid(),
            Name = name.Trim(),
            Kind = kind,
            Value = value.Trim(),
            Description = Truncate(description, 512),
            CreatedAtUtc = DateTimeOffset.UtcNow,
            CreatedBy = actorLogin.Trim(),
        };
        db.NetObjects.Add(o);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.NetObjectCreate, o.Name, after: Display(o), cancellationToken: ct)
            .ConfigureAwait(false);
        return o;
    }

    public async Task UpdateAsync(
        Guid id,
        string name,
        string value,
        string? description,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ObjectsEdit, ct).ConfigureAwait(false);
        ValidateName(name);
        var o = await db.NetObjects.FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Объект не найден.");
        NetObjectValue.ValidateOrThrow(o.Kind, value);
        if (await db.NetObjects.AnyAsync(x => x.Name == name.Trim() && x.Id != id, ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Объект с таким именем уже есть.");
        }

        var before = Display(o);
        o.Name = name.Trim();
        o.Value = value.Trim();
        o.Description = Truncate(description, 512);
        o.UpdatedAtUtc = DateTimeOffset.UtcNow;
        o.UpdatedBy = actorLogin.Trim();
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.NetObjectUpdate, o.Name, before: before, after: Display(o), cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task DeleteAsync(Guid id, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ObjectsEdit, ct).ConfigureAwait(false);
        var usages = await UsageAsync(id, ct).ConfigureAwait(false);
        if (usages.Count > 0)
        {
            throw new InvalidOperationException(
                "Объект используется: " + string.Join("; ", usages));
        }

        var o = await db.NetObjects.FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Объект не найден.");
        var name = o.Name;
        db.NetObjects.Remove(o);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.NetObjectDelete, name, before: name, cancellationToken: ct)
            .ConfigureAwait(false);
    }

    private static void ValidateName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentOutOfRangeException(null, "Укажите имя объекта.");
        }

        if (name.Trim().Length > 128)
        {
            throw new ArgumentOutOfRangeException(null, "Имя объекта длиннее 128 символов.");
        }
    }

    private static string Display(NetObject o) =>
        $"{o.Name} ({(o.Kind == NetObjectKind.Addresses ? "адреса" : "сервис")}: {o.Value})";

    private static string? Truncate(string? v, int max) =>
        v is null ? null : v.Length <= max ? v : v[..max];
}
