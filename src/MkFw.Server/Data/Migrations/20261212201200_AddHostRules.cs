using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddHostRules : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "AppliedVersion",
                table: "hosts",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0L);

            migrationBuilder.AddColumn<string>(
                name: "ApplyError",
                table: "hosts",
                type: "TEXT",
                maxLength: 1024,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ApplyStatus",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                defaultValue: "None");

            migrationBuilder.AddColumn<string>(
                name: "DesiredHash",
                table: "hosts",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "DesiredVersion",
                table: "hosts",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0L);

            migrationBuilder.AddColumn<string>(
                name: "InboundDefault",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                defaultValue: "AsIs");

            migrationBuilder.AddColumn<string>(
                name: "InterfacesJson",
                table: "host_states",
                type: "TEXT",
                nullable: false,
                defaultValue: "[]");

            migrationBuilder.CreateTable(
                name: "host_rules",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    HostId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Order = table.Column<int>(type: "INTEGER", nullable: false),
                    Direction = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    Action = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    Protocol = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    Ports = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    RemoteAddresses = table.Column<string>(type: "TEXT", maxLength: 1024, nullable: false),
                    Comment = table.Column<string>(type: "TEXT", maxLength: 512, nullable: true),
                    Enabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    CreatedBy = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    UpdatedBy = table.Column<string>(type: "TEXT", maxLength: 128, nullable: true),
                    UpdatedAtUtc = table.Column<long>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_rules", x => x.Id);
                    table.ForeignKey(
                        name: "FK_host_rules_hosts_HostId",
                        column: x => x.HostId,
                        principalTable: "hosts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_host_rules_HostId_Order",
                table: "host_rules",
                columns: new[] { "HostId", "Order" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "host_rules");

            migrationBuilder.DropColumn(
                name: "AppliedVersion",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "ApplyError",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "ApplyStatus",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "DesiredHash",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "DesiredVersion",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "InboundDefault",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "InterfacesJson",
                table: "host_states");
        }
    }
}
