using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Data;

public sealed class MkFwDbContext(DbContextOptions<MkFwDbContext> options) : DbContext(options)
{
    public DbSet<Setting> Settings => Set<Setting>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        var setting = modelBuilder.Entity<Setting>();
        setting.ToTable("settings");
        setting.HasKey(x => x.Key);
        setting.Property(x => x.Key).HasMaxLength(128);
        setting.Property(x => x.Value).IsRequired();
        setting.Property(x => x.UpdatedBy).HasMaxLength(256);
    }
}
