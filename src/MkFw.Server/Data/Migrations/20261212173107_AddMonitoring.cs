using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddMonitoring : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "NetStatsOverride",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "NetStatsStatus",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "NetStatsStatusReason",
                table: "hosts",
                type: "TEXT",
                maxLength: 512,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "host_states",
                columns: table => new
                {
                    HostId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Backend = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    RulesJson = table.Column<string>(type: "TEXT", nullable: false),
                    RulesHash = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    PortsJson = table.Column<string>(type: "TEXT", nullable: false),
                    PortsHash = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    CollectedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    ReceivedAtUtc = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_states", x => x.HostId);
                    table.ForeignKey(
                        name: "FK_host_states_hosts_HostId",
                        column: x => x.HostId,
                        principalTable: "hosts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "net_connections",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    HostId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Direction = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    Protocol = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    LocalPort = table.Column<int>(type: "INTEGER", nullable: true),
                    RemoteAddress = table.Column<string>(type: "TEXT", maxLength: 64, nullable: true),
                    RemotePort = table.Column<int>(type: "INTEGER", nullable: true),
                    Process = table.Column<string>(type: "TEXT", maxLength: 512, nullable: true),
                    ConnCount = table.Column<long>(type: "INTEGER", nullable: false),
                    FirstSeenUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    LastSeenUtc = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_net_connections", x => x.Id);
                    table.ForeignKey(
                        name: "FK_net_connections_hosts_HostId",
                        column: x => x.HostId,
                        principalTable: "hosts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_net_connections_HostId_Direction_Protocol_LocalPort_RemoteAddress_RemotePort_Process",
                table: "net_connections",
                columns: new[] { "HostId", "Direction", "Protocol", "LocalPort", "RemoteAddress", "RemotePort", "Process" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_net_connections_LastSeenUtc",
                table: "net_connections",
                column: "LastSeenUtc");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "host_states");

            migrationBuilder.DropTable(
                name: "net_connections");

            migrationBuilder.DropColumn(
                name: "NetStatsOverride",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "NetStatsStatus",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "NetStatsStatusReason",
                table: "hosts");
        }
    }
}
