using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class AgentSelfUpdate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<Guid>(
                name: "PolicyId",
                table: "rollouts",
                type: "TEXT",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "TEXT");

            migrationBuilder.AddColumn<string>(
                name: "Kind",
                table: "rollouts",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                defaultValue: "Policy");

            migrationBuilder.AddColumn<string>(
                name: "TargetAgentVersion",
                table: "rollouts",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PackageFormat",
                table: "hosts",
                type: "TEXT",
                maxLength: 8,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "UpdateAllowNoRollback",
                table: "hosts",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "UpdateDetail",
                table: "hosts",
                type: "TEXT",
                maxLength: 2048,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "UpdateFinishedAtUtc",
                table: "hosts",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "UpdateReason",
                table: "hosts",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "UpdateRequestId",
                table: "hosts",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "UpdateRequestedAtUtc",
                table: "hosts",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "UpdateStatus",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                defaultValue: "None");

            migrationBuilder.AddColumn<string>(
                name: "UpdateTargetVersion",
                table: "hosts",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_rollouts_Kind",
                table: "rollouts",
                column: "Kind");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // сначала строки AgentUpdate (PolicyId null) — иначе AlterColumn PolicyId NOT NULL упадёт
            migrationBuilder.Sql(
                """
                DELETE FROM rollout_hosts
                WHERE RolloutId IN (SELECT Id FROM rollouts WHERE Kind = 'AgentUpdate');
                """);
            migrationBuilder.Sql(
                """
                DELETE FROM rollouts WHERE Kind = 'AgentUpdate';
                """);

            migrationBuilder.DropIndex(
                name: "IX_rollouts_Kind",
                table: "rollouts");

            migrationBuilder.DropColumn(
                name: "Kind",
                table: "rollouts");

            migrationBuilder.DropColumn(
                name: "TargetAgentVersion",
                table: "rollouts");

            migrationBuilder.DropColumn(
                name: "PackageFormat",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "UpdateAllowNoRollback",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "UpdateDetail",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "UpdateFinishedAtUtc",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "UpdateReason",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "UpdateRequestId",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "UpdateRequestedAtUtc",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "UpdateStatus",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "UpdateTargetVersion",
                table: "hosts");

            migrationBuilder.AlterColumn<Guid>(
                name: "PolicyId",
                table: "rollouts",
                type: "TEXT",
                nullable: false,
                defaultValue: new Guid("00000000-0000-0000-0000-000000000000"),
                oldClrType: typeof(Guid),
                oldType: "TEXT",
                oldNullable: true);
        }
    }
}
