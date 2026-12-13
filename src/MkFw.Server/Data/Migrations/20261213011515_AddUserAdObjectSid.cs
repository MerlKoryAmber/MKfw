using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddUserAdObjectSid : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "AdObjectSid",
                table: "users",
                type: "TEXT",
                maxLength: 184,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_users_AdObjectSid",
                table: "users",
                column: "AdObjectSid");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_users_AdObjectSid",
                table: "users");

            migrationBuilder.DropColumn(
                name: "AdObjectSid",
                table: "users");
        }
    }
}
