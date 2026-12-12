using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Data;

public sealed class MkFwDbContext(DbContextOptions<MkFwDbContext> options) : DbContext(options)
{
    public DbSet<Setting> Settings => Set<Setting>();

    public DbSet<User> Users => Set<User>();

    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        var setting = modelBuilder.Entity<Setting>();
        setting.ToTable("settings");
        setting.HasKey(x => x.Key);
        setting.Property(x => x.Key).HasMaxLength(128);
        setting.Property(x => x.Value).IsRequired();
        setting.Property(x => x.UpdatedBy).HasMaxLength(256);

        var user = modelBuilder.Entity<User>();
        user.ToTable("users");
        user.HasKey(x => x.Id);
        user.Property(x => x.Login).HasMaxLength(64).IsRequired().UseCollation("NOCASE");
        user.HasIndex(x => x.Login).IsUnique();
        user.Property(x => x.DisplayName).HasMaxLength(128).IsRequired();
        user.Property(x => x.PasswordHash).IsRequired();
        user.Property(x => x.Role).HasConversion<string>().HasMaxLength(32);

        var audit = modelBuilder.Entity<AuditEntry>();
        audit.ToTable("audit_entries");
        audit.HasKey(x => x.Id);
        audit.Property(x => x.Actor).HasMaxLength(128).IsRequired();
        audit.Property(x => x.Action).HasMaxLength(64).IsRequired();
        audit.Property(x => x.Target).HasMaxLength(256);
        audit.Property(x => x.SourceIp).HasMaxLength(64);
        // SQLite: DateTimeOffset в ORDER BY / ExecuteDelete не переводится — храним UTC ticks.
        audit.Property(x => x.TimeUtc)
            .HasConversion(
                v => v.UtcTicks,
                v => new DateTimeOffset(v, TimeSpan.Zero));
        audit.HasIndex(x => x.TimeUtc);
        audit.HasIndex(x => x.Actor);
        audit.HasIndex(x => x.Action);
    }
}
