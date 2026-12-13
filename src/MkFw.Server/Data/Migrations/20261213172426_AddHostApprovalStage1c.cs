using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddHostApprovalStage1c : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ApprovalState",
                table: "hosts",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                defaultValue: "Approved");

            migrationBuilder.AddColumn<Guid>(
                name: "EnrollTokenId",
                table: "hosts",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "TokenProtected",
                table: "enroll_tokens",
                type: "TEXT",
                maxLength: 4096,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_hosts_EnrollTokenId",
                table: "hosts",
                column: "EnrollTokenId");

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

            migrationBuilder.DropIndex(
                name: "IX_hosts_EnrollTokenId",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "ApprovalState",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "EnrollTokenId",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "TokenProtected",
                table: "enroll_tokens");
        }
    }
}
