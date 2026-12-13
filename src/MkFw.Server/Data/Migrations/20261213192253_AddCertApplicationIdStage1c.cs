using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddCertApplicationIdStage1c : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "ApplicationId",
                table: "agent_certificates",
                type: "TEXT",
                nullable: false,
                defaultValue: new Guid("00000000-0000-0000-0000-000000000000"));

            migrationBuilder.Sql(
                """
                UPDATE agent_certificates SET ApplicationId = HostId WHERE IsPendingReplacement = 0;
                UPDATE agent_certificates SET ApplicationId = lower(
                  substr(hex(randomblob(4)),1,8) || '-' ||
                  substr(hex(randomblob(2)),1,4) || '-' ||
                  '4' || substr(hex(randomblob(2)),1,3) || '-' ||
                  substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)),1,3) || '-' ||
                  substr(hex(randomblob(6)),1,12)
                ) WHERE IsPendingReplacement = 1;
                """);

            migrationBuilder.CreateIndex(
                name: "IX_agent_certificates_ApplicationId",
                table: "agent_certificates",
                column: "ApplicationId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_agent_certificates_ApplicationId",
                table: "agent_certificates");

            migrationBuilder.DropColumn(
                name: "ApplicationId",
                table: "agent_certificates");
        }
    }
}
