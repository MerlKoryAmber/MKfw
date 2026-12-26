using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class RuleDrift : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "DriftAction",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DriftJson",
                table: "hosts",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DriftOfflineAction",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "DriftSinceUtc",
                table: "hosts",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DriftState",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                defaultValue: "None");

            migrationBuilder.AddColumn<Guid>(
                name: "RestoreRequestId",
                table: "hosts",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DriftAction",
                table: "host_groups",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DriftOfflineAction",
                table: "host_groups",
                type: "TEXT",
                maxLength: 32,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "DriftAction",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "DriftJson",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "DriftOfflineAction",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "DriftSinceUtc",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "DriftState",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "RestoreRequestId",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "DriftAction",
                table: "host_groups");

            migrationBuilder.DropColumn(
                name: "DriftOfflineAction",
                table: "host_groups");
        }
    }
}
