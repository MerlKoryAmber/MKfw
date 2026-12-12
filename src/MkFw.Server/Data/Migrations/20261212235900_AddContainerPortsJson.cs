using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    [DbContext(typeof(MkFw.Server.Data.MkFwDbContext))]
    [Migration("20261212235900_AddContainerPortsJson")]
    public class AddContainerPortsJson : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ContainerPortsJson",
                table: "host_states",
                type: "TEXT",
                nullable: false,
                defaultValue: "[]");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ContainerPortsJson",
                table: "host_states");
        }
    }
}
