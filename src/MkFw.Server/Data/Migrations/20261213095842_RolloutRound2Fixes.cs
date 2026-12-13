using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class RolloutRound2Fixes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_rollout_hosts_hosts_HostId",
                table: "rollout_hosts");

            migrationBuilder.AddColumn<string>(
                name: "LastActor",
                table: "rollouts",
                type: "TEXT",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "Revision",
                table: "rollouts",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0L);

            migrationBuilder.AlterColumn<Guid>(
                name: "HostId",
                table: "rollout_hosts",
                type: "TEXT",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "TEXT");

            migrationBuilder.AddColumn<string>(
                name: "HostName",
                table: "rollout_hosts",
                type: "TEXT",
                maxLength: 256,
                nullable: false,
                defaultValue: "");

            // Снимок имени для уже существующих строк выкатки.
            migrationBuilder.Sql(
                """
                UPDATE rollout_hosts
                SET HostName = (
                    SELECT h.Hostname FROM hosts h WHERE h.Id = rollout_hosts.HostId
                )
                WHERE HostName = '' AND HostId IS NOT NULL;
                """);

            migrationBuilder.AddForeignKey(
                name: "FK_rollout_hosts_hosts_HostId",
                table: "rollout_hosts",
                column: "HostId",
                principalTable: "hosts",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_rollout_hosts_hosts_HostId",
                table: "rollout_hosts");

            migrationBuilder.DropColumn(
                name: "LastActor",
                table: "rollouts");

            migrationBuilder.DropColumn(
                name: "Revision",
                table: "rollouts");

            migrationBuilder.DropColumn(
                name: "HostName",
                table: "rollout_hosts");

            migrationBuilder.AlterColumn<Guid>(
                name: "HostId",
                table: "rollout_hosts",
                type: "TEXT",
                nullable: false,
                defaultValue: new Guid("00000000-0000-0000-0000-000000000000"),
                oldClrType: typeof(Guid),
                oldType: "TEXT",
                oldNullable: true);

            migrationBuilder.AddForeignKey(
                name: "FK_rollout_hosts_hosts_HostId",
                table: "rollout_hosts",
                column: "HostId",
                principalTable: "hosts",
                principalColumn: "Id",
                onDelete: ReferentialAction.Restrict);
        }
    }
}
