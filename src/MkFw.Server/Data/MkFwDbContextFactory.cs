using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace MkFw.Server.Data;

public sealed class MkFwDbContextFactory : IDesignTimeDbContextFactory<MkFwDbContext>
{
    public MkFwDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<MkFwDbContext>()
            .UseSqlite("Data Source=design-time.db")
            .Options;
        return new MkFwDbContext(options);
    }
}
