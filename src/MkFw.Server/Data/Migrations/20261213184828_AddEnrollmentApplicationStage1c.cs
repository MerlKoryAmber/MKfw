using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddEnrollmentApplicationStage1c : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "ApprovalRevision",
                table: "hosts",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<Guid>(
                name: "EnrollTokenId",
                table: "agent_certificates",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RequestedAgentVersion",
                table: "agent_certificates",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "RequestedAtUtc",
                table: "agent_certificates",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RequestedHostname",
                table: "agent_certificates",
                type: "TEXT",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RequestedIpAddresses",
                table: "agent_certificates",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RequestedOsFamily",
                table: "agent_certificates",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RequestedOsName",
                table: "agent_certificates",
                type: "TEXT",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RequestedOsVersion",
                table: "agent_certificates",
                type: "TEXT",
                maxLength: 128,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_agent_certificates_EnrollTokenId",
                table: "agent_certificates",
                column: "EnrollTokenId");

            migrationBuilder.AddForeignKey(
                name: "FK_agent_certificates_enroll_tokens_EnrollTokenId",
                table: "agent_certificates",
                column: "EnrollTokenId",
                principalTable: "enroll_tokens",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);

            // Модель уже содержала FK hosts→enroll_tokens, применённая AddHostApprovalStage1c его не создавала.
            migrationBuilder.AddForeignKey(
                name: "FK_hosts_enroll_tokens_EnrollTokenId",
                table: "hosts",
                column: "EnrollTokenId",
                principalTable: "enroll_tokens",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_hosts_enroll_tokens_EnrollTokenId",
                table: "hosts");

            migrationBuilder.DropForeignKey(
                name: "FK_agent_certificates_enroll_tokens_EnrollTokenId",
                table: "agent_certificates");

            migrationBuilder.DropIndex(
                name: "IX_agent_certificates_EnrollTokenId",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "ApprovalRevision",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "EnrollTokenId",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "RequestedAgentVersion",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "RequestedAtUtc",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "RequestedHostname",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "RequestedIpAddresses",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "RequestedOsFamily",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "RequestedOsName",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "RequestedOsVersion",
                table: "agent_certificates");
        }
    }
}
