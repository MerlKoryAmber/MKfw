using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Data;

public sealed class MkFwDbContext(DbContextOptions<MkFwDbContext> options) : DbContext(options)
{
    public DbSet<Setting> Settings => Set<Setting>();

    public DbSet<User> Users => Set<User>();

    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();

    public DbSet<Entities.Host> Hosts => Set<Entities.Host>();

    public DbSet<AgentCertificate> AgentCertificates => Set<AgentCertificate>();

    public DbSet<EnrollToken> EnrollTokens => Set<EnrollToken>();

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

        var host = modelBuilder.Entity<Entities.Host>();
        host.ToTable("hosts");
        host.HasKey(x => x.Id);
        host.Property(x => x.MachineId).HasMaxLength(128).IsRequired();
        host.HasIndex(x => x.MachineId).IsUnique();
        host.Property(x => x.Hostname).HasMaxLength(256).IsRequired();
        host.Property(x => x.OsFamily).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.OsName).HasMaxLength(128).IsRequired();
        host.Property(x => x.OsVersion).HasMaxLength(128).IsRequired();
        host.Property(x => x.IpAddresses).IsRequired();
        host.Property(x => x.AgentVersion).HasMaxLength(64).IsRequired();
        host.Property(x => x.Mode).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.Comment).HasMaxLength(512);
        host.Property(x => x.RevokedBy).HasMaxLength(128);
        host.Property(x => x.EnrolledAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        host.Property(x => x.LastSeenAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        host.Property(x => x.RevokedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);

        var cert = modelBuilder.Entity<AgentCertificate>();
        cert.ToTable("agent_certificates");
        cert.HasKey(x => x.Thumbprint);
        cert.Property(x => x.Thumbprint).HasMaxLength(64);
        cert.Property(x => x.SerialNumber).HasMaxLength(64).IsRequired();
        cert.HasIndex(x => x.HostId);
        cert.HasOne(x => x.Host)
            .WithMany(x => x.Certificates)
            .HasForeignKey(x => x.HostId)
            .OnDelete(DeleteBehavior.Cascade);
        cert.Property(x => x.NotBeforeUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        cert.Property(x => x.NotAfterUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        cert.Property(x => x.IssuedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        cert.Property(x => x.RevokedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);

        var token = modelBuilder.Entity<EnrollToken>();
        token.ToTable("enroll_tokens");
        token.HasKey(x => x.Id);
        token.Property(x => x.Kind).HasConversion<string>().HasMaxLength(32);
        token.Property(x => x.TokenHash).HasMaxLength(64).IsRequired();
        token.HasIndex(x => x.TokenHash).IsUnique();
        token.Property(x => x.Name).HasMaxLength(128).IsRequired();
        token.Property(x => x.CreatedBy).HasMaxLength(128).IsRequired();
        token.Property(x => x.CreatedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        token.Property(x => x.ExpiresAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        token.Property(x => x.LastUsedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        token.Property(x => x.RevokedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
    }
}
