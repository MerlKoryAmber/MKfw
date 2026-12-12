using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MkFw.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddPoliciesStage5a : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "InboundDefaultInherited",
                table: "hosts",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "ModeInherited",
                table: "hosts",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<Guid>(
                name: "AddressObjectId",
                table: "host_rules",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "ServiceObjectId",
                table: "host_rules",
                type: "TEXT",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "host_groups",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    Description = table.Column<string>(type: "TEXT", maxLength: 512, nullable: true),
                    Order = table.Column<int>(type: "INTEGER", nullable: false),
                    OsFilter = table.Column<string>(type: "TEXT", maxLength: 32, nullable: true),
                    Mode = table.Column<string>(type: "TEXT", maxLength: 32, nullable: true),
                    InboundDefault = table.Column<string>(type: "TEXT", maxLength: 32, nullable: true),
                    NetStatsOverride = table.Column<string>(type: "TEXT", maxLength: 32, nullable: true),
                    HostRulesEnabled = table.Column<bool>(type: "INTEGER", nullable: true),
                    CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    CreatedBy = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    UpdatedAtUtc = table.Column<long>(type: "INTEGER", nullable: true),
                    UpdatedBy = table.Column<string>(type: "TEXT", maxLength: 128, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_groups", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "host_tags",
                columns: table => new
                {
                    HostId = table.Column<Guid>(type: "TEXT", nullable: false),
                    TagNormalized = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    TagDisplay = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_tags", x => new { x.HostId, x.TagNormalized });
                    table.ForeignKey(
                        name: "FK_host_tags_hosts_HostId",
                        column: x => x.HostId,
                        principalTable: "hosts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "net_objects",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    Kind = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Value = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: false),
                    Description = table.Column<string>(type: "TEXT", maxLength: 512, nullable: true),
                    CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    CreatedBy = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    UpdatedAtUtc = table.Column<long>(type: "INTEGER", nullable: true),
                    UpdatedBy = table.Column<string>(type: "TEXT", maxLength: 128, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_net_objects", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "policies",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    Description = table.Column<string>(type: "TEXT", maxLength: 512, nullable: true),
                    InboundDefault = table.Column<string>(type: "TEXT", maxLength: 32, nullable: true),
                    Enabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    Version = table.Column<long>(type: "INTEGER", nullable: false),
                    CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    CreatedBy = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    UpdatedAtUtc = table.Column<long>(type: "INTEGER", nullable: true),
                    UpdatedBy = table.Column<string>(type: "TEXT", maxLength: 128, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_policies", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "host_group_members",
                columns: table => new
                {
                    HostGroupId = table.Column<Guid>(type: "TEXT", nullable: false),
                    HostId = table.Column<Guid>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_group_members", x => new { x.HostGroupId, x.HostId });
                    table.ForeignKey(
                        name: "FK_host_group_members_host_groups_HostGroupId",
                        column: x => x.HostGroupId,
                        principalTable: "host_groups",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_host_group_members_hosts_HostId",
                        column: x => x.HostId,
                        principalTable: "hosts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "host_group_tags",
                columns: table => new
                {
                    HostGroupId = table.Column<Guid>(type: "TEXT", nullable: false),
                    TagNormalized = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    TagDisplay = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_group_tags", x => new { x.HostGroupId, x.TagNormalized });
                    table.ForeignKey(
                        name: "FK_host_group_tags_host_groups_HostGroupId",
                        column: x => x.HostGroupId,
                        principalTable: "host_groups",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "policy_assignments",
                columns: table => new
                {
                    PolicyId = table.Column<Guid>(type: "TEXT", nullable: false),
                    HostGroupId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Enabled = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_policy_assignments", x => new { x.PolicyId, x.HostGroupId });
                    table.ForeignKey(
                        name: "FK_policy_assignments_host_groups_HostGroupId",
                        column: x => x.HostGroupId,
                        principalTable: "host_groups",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_policy_assignments_policies_PolicyId",
                        column: x => x.PolicyId,
                        principalTable: "policies",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "policy_rules",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    PolicyId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Order = table.Column<int>(type: "INTEGER", nullable: false),
                    Direction = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    Action = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    Protocol = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    Ports = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    RemoteAddresses = table.Column<string>(type: "TEXT", maxLength: 1024, nullable: false),
                    ServiceObjectId = table.Column<Guid>(type: "TEXT", nullable: true),
                    AddressObjectId = table.Column<Guid>(type: "TEXT", nullable: true),
                    Comment = table.Column<string>(type: "TEXT", maxLength: 512, nullable: true),
                    Enabled = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_policy_rules", x => x.Id);
                    table.ForeignKey(
                        name: "FK_policy_rules_net_objects_AddressObjectId",
                        column: x => x.AddressObjectId,
                        principalTable: "net_objects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_policy_rules_net_objects_ServiceObjectId",
                        column: x => x.ServiceObjectId,
                        principalTable: "net_objects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_policy_rules_policies_PolicyId",
                        column: x => x.PolicyId,
                        principalTable: "policies",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_host_rules_AddressObjectId",
                table: "host_rules",
                column: "AddressObjectId");

            migrationBuilder.CreateIndex(
                name: "IX_host_rules_ServiceObjectId",
                table: "host_rules",
                column: "ServiceObjectId");

            migrationBuilder.CreateIndex(
                name: "IX_host_group_members_HostId",
                table: "host_group_members",
                column: "HostId");

            migrationBuilder.CreateIndex(
                name: "IX_host_groups_Name",
                table: "host_groups",
                column: "Name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_host_groups_Order",
                table: "host_groups",
                column: "Order");

            migrationBuilder.CreateIndex(
                name: "IX_net_objects_Name",
                table: "net_objects",
                column: "Name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_policies_Name",
                table: "policies",
                column: "Name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_policy_assignments_HostGroupId",
                table: "policy_assignments",
                column: "HostGroupId");

            migrationBuilder.CreateIndex(
                name: "IX_policy_rules_AddressObjectId",
                table: "policy_rules",
                column: "AddressObjectId");

            migrationBuilder.CreateIndex(
                name: "IX_policy_rules_PolicyId_Order",
                table: "policy_rules",
                columns: new[] { "PolicyId", "Order" });

            migrationBuilder.CreateIndex(
                name: "IX_policy_rules_ServiceObjectId",
                table: "policy_rules",
                column: "ServiceObjectId");

            migrationBuilder.AddForeignKey(
                name: "FK_host_rules_net_objects_AddressObjectId",
                table: "host_rules",
                column: "AddressObjectId",
                principalTable: "net_objects",
                principalColumn: "Id",
                onDelete: ReferentialAction.Restrict);

            migrationBuilder.AddForeignKey(
                name: "FK_host_rules_net_objects_ServiceObjectId",
                table: "host_rules",
                column: "ServiceObjectId",
                principalTable: "net_objects",
                principalColumn: "Id",
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_host_rules_net_objects_AddressObjectId",
                table: "host_rules");

            migrationBuilder.DropForeignKey(
                name: "FK_host_rules_net_objects_ServiceObjectId",
                table: "host_rules");

            migrationBuilder.DropTable(
                name: "host_group_members");

            migrationBuilder.DropTable(
                name: "host_group_tags");

            migrationBuilder.DropTable(
                name: "host_tags");

            migrationBuilder.DropTable(
                name: "policy_assignments");

            migrationBuilder.DropTable(
                name: "policy_rules");

            migrationBuilder.DropTable(
                name: "host_groups");

            migrationBuilder.DropTable(
                name: "net_objects");

            migrationBuilder.DropTable(
                name: "policies");

            migrationBuilder.DropIndex(
                name: "IX_host_rules_AddressObjectId",
                table: "host_rules");

            migrationBuilder.DropIndex(
                name: "IX_host_rules_ServiceObjectId",
                table: "host_rules");

            migrationBuilder.DropColumn(
                name: "InboundDefaultInherited",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "ModeInherited",
                table: "hosts");

            migrationBuilder.DropColumn(
                name: "AddressObjectId",
                table: "host_rules");

            migrationBuilder.DropColumn(
                name: "ServiceObjectId",
                table: "host_rules");
        }
    }
}
