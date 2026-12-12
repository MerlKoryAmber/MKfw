using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <summary>
    /// Ключ связи без NULL (SQLite: NULL в уникальном индексе различны → дубли). Связи, собранные 0.4.0
    /// со старым ключом (локальный эфемерный порт у исходящих), неверны по смыслу — очищаются; агенты
    /// пришлют заново. Отсутствующее значение ключа — 0 / пустая строка.
    /// </summary>
    public partial class NetConnectionKeysNotNull : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DELETE FROM net_connections;");

            migrationBuilder.AlterColumn<int>(
                name: "LocalPort", table: "net_connections", type: "INTEGER", nullable: false, defaultValue: 0,
                oldClrType: typeof(int), oldType: "INTEGER", oldNullable: true);
            migrationBuilder.AlterColumn<string>(
                name: "RemoteAddress", table: "net_connections", type: "TEXT", maxLength: 64, nullable: false, defaultValue: "",
                oldClrType: typeof(string), oldType: "TEXT", oldMaxLength: 64, oldNullable: true);
            migrationBuilder.AlterColumn<int>(
                name: "RemotePort", table: "net_connections", type: "INTEGER", nullable: false, defaultValue: 0,
                oldClrType: typeof(int), oldType: "INTEGER", oldNullable: true);
            migrationBuilder.AlterColumn<string>(
                name: "Process", table: "net_connections", type: "TEXT", maxLength: 512, nullable: false, defaultValue: "",
                oldClrType: typeof(string), oldType: "TEXT", oldMaxLength: 512, oldNullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<int>(
                name: "LocalPort", table: "net_connections", type: "INTEGER", nullable: true,
                oldClrType: typeof(int), oldType: "INTEGER");
            migrationBuilder.AlterColumn<string>(
                name: "RemoteAddress", table: "net_connections", type: "TEXT", maxLength: 64, nullable: true,
                oldClrType: typeof(string), oldType: "TEXT", oldMaxLength: 64);
            migrationBuilder.AlterColumn<int>(
                name: "RemotePort", table: "net_connections", type: "INTEGER", nullable: true,
                oldClrType: typeof(int), oldType: "INTEGER");
            migrationBuilder.AlterColumn<string>(
                name: "Process", table: "net_connections", type: "TEXT", maxLength: 512, nullable: true,
                oldClrType: typeof(string), oldType: "TEXT", oldMaxLength: 512);
        }
    }
}
