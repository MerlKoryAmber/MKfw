using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Data;

public sealed class MkFwDbContext(DbContextOptions<MkFwDbContext> options) : DbContext(options)
{
    public DbSet<Setting> Settings => Set<Setting>();

    public DbSet<User> Users => Set<User>();

    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();

    public DbSet<Entities.Host> Hosts => Set<Entities.Host>();

    public DbSet<AgentCertificate> AgentCertificates => Set<AgentCertificate>();

    public DbSet<EnrollToken> EnrollTokens => Set<EnrollToken>();

    public DbSet<HostState> HostStates => Set<HostState>();

    public DbSet<NetConnection> NetConnections => Set<NetConnection>();

    public DbSet<HostRule> HostRules => Set<HostRule>();

    public DbSet<HostDesiredState> HostDesiredStates => Set<HostDesiredState>();

    public DbSet<HostGroup> HostGroups => Set<HostGroup>();

    public DbSet<HostGroupMember> HostGroupMembers => Set<HostGroupMember>();

    public DbSet<HostGroupTag> HostGroupTags => Set<HostGroupTag>();

    public DbSet<HostTag> HostTags => Set<HostTag>();

    public DbSet<NetObject> NetObjects => Set<NetObject>();

    public DbSet<Policy> Policies => Set<Policy>();

    public DbSet<PolicyRule> PolicyRules => Set<PolicyRule>();

    public DbSet<PolicyAssignment> PolicyAssignments => Set<PolicyAssignment>();

    public DbSet<Rollout> Rollouts => Set<Rollout>();

    public DbSet<RolloutHost> RolloutHosts => Set<RolloutHost>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        var setting = modelBuilder.Entity<Setting>();
        setting.ToTable("settings");
        setting.HasKey(x => x.Key);
        setting.Property(x => x.Key).HasMaxLength(128);
        setting.Property(x => x.Value).IsRequired();
        setting.Property(x => x.UpdatedBy).HasMaxLength(256);

        var user = modelBuilder.Entity<User>();
        user.ToTable("users");
        user.HasKey(x => x.Id);
        user.Property(x => x.Login).HasMaxLength(64).IsRequired().UseCollation("NOCASE");
        user.HasIndex(x => x.Login).IsUnique();
        user.Property(x => x.DisplayName).HasMaxLength(128).IsRequired();
        user.Property(x => x.PasswordHash).IsRequired();
        user.Property(x => x.Role).HasConversion<string>().HasMaxLength(32);
        user.Property(x => x.AuthSource).HasConversion<string>().HasMaxLength(32);
        user.Property(x => x.AdUserDn).HasMaxLength(512);
        user.Property(x => x.AdObjectSid).HasMaxLength(184);
        user.HasIndex(x => x.AdObjectSid);
        user.Property(x => x.AdMappedGroup).HasMaxLength(512);

        var audit = modelBuilder.Entity<AuditEntry>();
        audit.ToTable("audit_entries");
        audit.HasKey(x => x.Id);
        audit.Property(x => x.Actor).HasMaxLength(128).IsRequired();
        audit.Property(x => x.Action).HasMaxLength(64).IsRequired();
        audit.Property(x => x.Target).HasMaxLength(256);
        audit.Property(x => x.SourceIp).HasMaxLength(64);
        // SQLite: DateTimeOffset в ORDER BY / ExecuteDelete не переводится — храним UTC ticks.
        audit.Property(x => x.TimeUtc)
            .HasConversion(
                v => v.UtcTicks,
                v => new DateTimeOffset(v, TimeSpan.Zero));
        audit.HasIndex(x => x.TimeUtc);
        audit.HasIndex(x => x.Actor);
        audit.HasIndex(x => x.Action);

        var host = modelBuilder.Entity<Entities.Host>();
        host.ToTable("hosts");
        host.HasKey(x => x.Id);
        host.Property(x => x.MachineId).HasMaxLength(128).IsRequired();
        host.HasIndex(x => x.MachineId).IsUnique();
        host.Property(x => x.Hostname).HasMaxLength(256).IsRequired();
        host.Property(x => x.OsFamily).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.OsName).HasMaxLength(128).IsRequired();
        host.Property(x => x.OsVersion).HasMaxLength(128).IsRequired();
        host.Property(x => x.IpAddresses).IsRequired();
        host.Property(x => x.AgentVersion).HasMaxLength(64).IsRequired();
        host.Property(x => x.Mode).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.InboundDefault).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.DesiredHash).HasMaxLength(64);
        host.Property(x => x.ApplyStatus).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.ApplyError).HasMaxLength(1024);
        host.Property(x => x.DriftAction).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.DriftOfflineAction).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.DriftState).HasConversion<string>().HasMaxLength(32).HasDefaultValue(DriftState.None);
        host.Property(x => x.DriftSinceUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        host.Property(x => x.Comment).HasMaxLength(512);
        host.Property(x => x.RevokedBy).HasMaxLength(128);
        host.Property(x => x.EnrolledAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        host.Property(x => x.LastSeenAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        host.Property(x => x.RevokedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        host.Property(x => x.NetStatsOverride).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.NetStatsStatus).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.NetStatsStatusReason).HasMaxLength(512);
        host.Property(x => x.ApprovalState).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.ApprovalRevision).IsConcurrencyToken();
        host.Property(x => x.PackageFormat).HasMaxLength(8);
        host.Property(x => x.UpdateTargetVersion).HasMaxLength(64);
        host.Property(x => x.UpdateStatus).HasConversion<string>().HasMaxLength(32);
        host.Property(x => x.UpdateReason).HasMaxLength(64);
        host.Property(x => x.UpdateDetail).HasMaxLength(2048);
        host.Property(x => x.UpdateRequestedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        host.Property(x => x.UpdateFinishedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        host.HasOne(x => x.EnrollToken)
            .WithMany()
            .HasForeignKey(x => x.EnrollTokenId)
            .OnDelete(DeleteBehavior.SetNull);

        var hostState = modelBuilder.Entity<HostState>();
        hostState.ToTable("host_states");
        hostState.HasKey(x => x.HostId);
        hostState.Property(x => x.Backend).HasMaxLength(64).IsRequired();
        hostState.Property(x => x.RulesJson).IsRequired();
        hostState.Property(x => x.RulesHash).HasMaxLength(64).IsRequired();
        hostState.Property(x => x.PortsJson).IsRequired();
        hostState.Property(x => x.PortsHash).HasMaxLength(64).IsRequired();
        hostState.Property(x => x.InterfacesJson).IsRequired();
        hostState.Property(x => x.ContainerPortsJson).IsRequired();
        hostState.Property(x => x.CollectedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        hostState.Property(x => x.ReceivedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        hostState.HasOne(x => x.Host)
            .WithOne(x => x.State)
            .HasForeignKey<HostState>(x => x.HostId)
            .OnDelete(DeleteBehavior.Cascade);

        var net = modelBuilder.Entity<NetConnection>();
        net.ToTable("net_connections");
        net.HasKey(x => x.Id);
        net.Property(x => x.Direction).HasMaxLength(16).IsRequired();
        net.Property(x => x.Protocol).HasMaxLength(16).IsRequired();
        net.Property(x => x.RemoteAddress).HasMaxLength(64).IsRequired();
        net.Property(x => x.Process).HasMaxLength(512).IsRequired();
        net.Property(x => x.LocalPort).IsRequired();
        net.Property(x => x.RemotePort).IsRequired();
        net.Property(x => x.FirstSeenUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        net.Property(x => x.LastSeenUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        net.HasIndex(x => x.LastSeenUtc);
        net.HasIndex(x => new
            {
                x.HostId,
                x.Direction,
                x.Protocol,
                x.LocalPort,
                x.RemoteAddress,
                x.RemotePort,
                x.Process,
            })
            .IsUnique();
        net.HasOne(x => x.Host)
            .WithMany(x => x.NetConnections)
            .HasForeignKey(x => x.HostId)
            .OnDelete(DeleteBehavior.Cascade);

        var hostRule = modelBuilder.Entity<HostRule>();
        hostRule.ToTable("host_rules");
        hostRule.HasKey(x => x.Id);
        hostRule.Property(x => x.Direction).HasConversion<string>().HasMaxLength(16);
        hostRule.Property(x => x.Action).HasConversion<string>().HasMaxLength(16);
        hostRule.Property(x => x.Protocol).HasConversion<string>().HasMaxLength(16);
        hostRule.Property(x => x.Ports).HasMaxLength(256).IsRequired();
        hostRule.Property(x => x.RemoteAddresses).HasMaxLength(1024).IsRequired();
        hostRule.Property(x => x.Comment).HasMaxLength(512);
        hostRule.Property(x => x.CreatedBy).HasMaxLength(128).IsRequired();
        hostRule.Property(x => x.UpdatedBy).HasMaxLength(128);
        hostRule.Property(x => x.CreatedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        hostRule.Property(x => x.UpdatedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        hostRule.HasIndex(x => new { x.HostId, x.Order });
        hostRule.HasOne(x => x.Host)
            .WithMany(x => x.Rules)
            .HasForeignKey(x => x.HostId)
            .OnDelete(DeleteBehavior.Cascade);
        hostRule.HasOne(x => x.ServiceObject)
            .WithMany()
            .HasForeignKey(x => x.ServiceObjectId)
            .OnDelete(DeleteBehavior.Restrict);
        hostRule.HasOne(x => x.AddressObject)
            .WithMany()
            .HasForeignKey(x => x.AddressObjectId)
            .OnDelete(DeleteBehavior.Restrict);

        var desired = modelBuilder.Entity<HostDesiredState>();
        desired.ToTable("host_desired_states");
        desired.HasKey(x => x.HostId);
        desired.Property(x => x.Hash).HasMaxLength(64).IsRequired();
        desired.Property(x => x.RulesJson).IsRequired();
        desired.Property(x => x.CreatedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        desired.HasOne(x => x.Host)
            .WithOne(x => x.DesiredState)
            .HasForeignKey<HostDesiredState>(x => x.HostId)
            .OnDelete(DeleteBehavior.Cascade);

        var cert = modelBuilder.Entity<AgentCertificate>();
        cert.ToTable("agent_certificates");
        cert.HasKey(x => x.Thumbprint);
        cert.Property(x => x.Thumbprint).HasMaxLength(64);
        cert.Property(x => x.SerialNumber).HasMaxLength(64).IsRequired();
        cert.HasIndex(x => x.HostId);
        cert.HasIndex(x => x.ApplicationId);
        cert.HasOne(x => x.Host)
            .WithMany(x => x.Certificates)
            .HasForeignKey(x => x.HostId)
            .OnDelete(DeleteBehavior.Cascade);
        cert.Property(x => x.NotBeforeUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        cert.Property(x => x.NotAfterUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        cert.Property(x => x.IssuedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        cert.Property(x => x.RevokedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        cert.Property(x => x.RequestedHostname).HasMaxLength(256);
        cert.Property(x => x.RequestedOsFamily).HasMaxLength(32);
        cert.Property(x => x.RequestedOsName).HasMaxLength(128);
        cert.Property(x => x.RequestedOsVersion).HasMaxLength(128);
        cert.Property(x => x.RequestedAgentVersion).HasMaxLength(64);
        cert.Property(x => x.RequestedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        cert.Property(x => x.LastPolledAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        cert.HasOne(x => x.EnrollToken)
            .WithMany()
            .HasForeignKey(x => x.EnrollTokenId)
            .OnDelete(DeleteBehavior.SetNull);

        var token = modelBuilder.Entity<EnrollToken>();
        token.ToTable("enroll_tokens");
        token.HasKey(x => x.Id);
        token.Property(x => x.Kind).HasConversion<string>().HasMaxLength(32);
        token.Property(x => x.TokenHash).HasMaxLength(64).IsRequired();
        token.Property(x => x.TokenProtected).HasMaxLength(4096);
        token.HasIndex(x => x.TokenHash).IsUnique();
        token.Property(x => x.Name).HasMaxLength(128).IsRequired();
        token.Property(x => x.CreatedBy).HasMaxLength(128).IsRequired();
        token.Property(x => x.CreatedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        token.Property(x => x.ExpiresAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        token.Property(x => x.LastUsedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        token.Property(x => x.RevokedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);

        var hostGroup = modelBuilder.Entity<HostGroup>();
        hostGroup.ToTable("host_groups");
        hostGroup.HasKey(x => x.Id);
        hostGroup.Property(x => x.Name).HasMaxLength(128).IsRequired();
        hostGroup.HasIndex(x => x.Name).IsUnique();
        hostGroup.Property(x => x.Description).HasMaxLength(512);
        hostGroup.Property(x => x.OsFilter).HasConversion<string>().HasMaxLength(32);
        hostGroup.Property(x => x.Mode).HasConversion<string>().HasMaxLength(32);
        hostGroup.Property(x => x.InboundDefault).HasConversion<string>().HasMaxLength(32);
        hostGroup.Property(x => x.NetStatsOverride).HasConversion<string>().HasMaxLength(32);
        hostGroup.Property(x => x.DriftAction).HasConversion<string>().HasMaxLength(32);
        hostGroup.Property(x => x.DriftOfflineAction).HasConversion<string>().HasMaxLength(32);
        hostGroup.Property(x => x.CreatedBy).HasMaxLength(128).IsRequired();
        hostGroup.Property(x => x.UpdatedBy).HasMaxLength(128);
        hostGroup.Property(x => x.CreatedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        hostGroup.Property(x => x.UpdatedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        hostGroup.HasIndex(x => x.Order);

        var groupMember = modelBuilder.Entity<HostGroupMember>();
        groupMember.ToTable("host_group_members");
        groupMember.HasKey(x => new { x.HostGroupId, x.HostId });
        groupMember.HasOne(x => x.HostGroup)
            .WithMany(x => x.Members)
            .HasForeignKey(x => x.HostGroupId)
            .OnDelete(DeleteBehavior.Cascade);
        groupMember.HasOne(x => x.Host)
            .WithMany(x => x.GroupMemberships)
            .HasForeignKey(x => x.HostId)
            .OnDelete(DeleteBehavior.Cascade);

        var groupTag = modelBuilder.Entity<HostGroupTag>();
        groupTag.ToTable("host_group_tags");
        groupTag.HasKey(x => new { x.HostGroupId, x.TagNormalized });
        groupTag.Property(x => x.TagNormalized).HasMaxLength(64).IsRequired();
        groupTag.Property(x => x.TagDisplay).HasMaxLength(64).IsRequired();
        groupTag.HasOne(x => x.HostGroup)
            .WithMany(x => x.Tags)
            .HasForeignKey(x => x.HostGroupId)
            .OnDelete(DeleteBehavior.Cascade);

        var hostTag = modelBuilder.Entity<HostTag>();
        hostTag.ToTable("host_tags");
        hostTag.HasKey(x => new { x.HostId, x.TagNormalized });
        hostTag.Property(x => x.TagNormalized).HasMaxLength(64).IsRequired();
        hostTag.Property(x => x.TagDisplay).HasMaxLength(64).IsRequired();
        hostTag.HasOne(x => x.Host)
            .WithMany(x => x.Tags)
            .HasForeignKey(x => x.HostId)
            .OnDelete(DeleteBehavior.Cascade);

        var netObj = modelBuilder.Entity<NetObject>();
        netObj.ToTable("net_objects");
        netObj.HasKey(x => x.Id);
        netObj.Property(x => x.Name).HasMaxLength(128).IsRequired();
        netObj.HasIndex(x => x.Name).IsUnique();
        netObj.Property(x => x.Kind).HasConversion<string>().HasMaxLength(32);
        netObj.Property(x => x.Value).HasMaxLength(2048).IsRequired();
        netObj.Property(x => x.Description).HasMaxLength(512);
        netObj.Property(x => x.CreatedBy).HasMaxLength(128).IsRequired();
        netObj.Property(x => x.UpdatedBy).HasMaxLength(128);
        netObj.Property(x => x.CreatedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        netObj.Property(x => x.UpdatedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);

        var policy = modelBuilder.Entity<Policy>();
        policy.ToTable("policies");
        policy.HasKey(x => x.Id);
        policy.Property(x => x.Name).HasMaxLength(128).IsRequired();
        policy.HasIndex(x => x.Name).IsUnique();
        policy.Property(x => x.Description).HasMaxLength(512);
        policy.Property(x => x.InboundDefault).HasConversion<string>().HasMaxLength(32);
        policy.Property(x => x.CreatedBy).HasMaxLength(128).IsRequired();
        policy.Property(x => x.UpdatedBy).HasMaxLength(128);
        policy.Property(x => x.CreatedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        policy.Property(x => x.UpdatedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);

        var policyRule = modelBuilder.Entity<PolicyRule>();
        policyRule.ToTable("policy_rules");
        policyRule.HasKey(x => x.Id);
        policyRule.Property(x => x.Direction).HasConversion<string>().HasMaxLength(16);
        policyRule.Property(x => x.Action).HasConversion<string>().HasMaxLength(16);
        policyRule.Property(x => x.Protocol).HasConversion<string>().HasMaxLength(16);
        policyRule.Property(x => x.Ports).HasMaxLength(256).IsRequired();
        policyRule.Property(x => x.RemoteAddresses).HasMaxLength(1024).IsRequired();
        policyRule.Property(x => x.Comment).HasMaxLength(512);
        policyRule.HasIndex(x => new { x.PolicyId, x.Order });
        policyRule.HasOne(x => x.Policy)
            .WithMany(x => x.Rules)
            .HasForeignKey(x => x.PolicyId)
            .OnDelete(DeleteBehavior.Cascade);
        policyRule.HasOne(x => x.ServiceObject)
            .WithMany()
            .HasForeignKey(x => x.ServiceObjectId)
            .OnDelete(DeleteBehavior.Restrict);
        policyRule.HasOne(x => x.AddressObject)
            .WithMany()
            .HasForeignKey(x => x.AddressObjectId)
            .OnDelete(DeleteBehavior.Restrict);

        var assignment = modelBuilder.Entity<PolicyAssignment>();
        assignment.ToTable("policy_assignments");
        assignment.HasKey(x => new { x.PolicyId, x.HostGroupId });
        assignment.HasOne(x => x.Policy)
            .WithMany(x => x.Assignments)
            .HasForeignKey(x => x.PolicyId)
            .OnDelete(DeleteBehavior.Cascade);
        assignment.HasOne(x => x.HostGroup)
            .WithMany(x => x.PolicyAssignments)
            .HasForeignKey(x => x.HostGroupId)
            .OnDelete(DeleteBehavior.Cascade);

        var rollout = modelBuilder.Entity<Rollout>();
        rollout.ToTable("rollouts");
        rollout.HasKey(x => x.Id);
        rollout.Property(x => x.Kind).HasConversion<string>().HasMaxLength(32);
        rollout.Property(x => x.PolicyName).HasMaxLength(128).IsRequired();
        rollout.Property(x => x.PolicyHash).HasMaxLength(128).IsRequired();
        rollout.Property(x => x.TargetAgentVersion).HasMaxLength(64);
        rollout.Property(x => x.Status).HasConversion<string>().HasMaxLength(32);
        rollout.Property(x => x.PauseReason).HasMaxLength(512);
        rollout.Property(x => x.CreatedBy).HasMaxLength(128).IsRequired();
        rollout.Property(x => x.LastActor).HasMaxLength(128);
        rollout.Property(x => x.Revision).IsConcurrencyToken();
        rollout.Property(x => x.CreatedAtUtc)
            .HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        rollout.Property(x => x.FinishedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        rollout.HasIndex(x => x.PolicyId);
        rollout.HasIndex(x => x.Kind);
        rollout.HasIndex(x => x.Status);
        rollout.HasIndex(x => x.CreatedAtUtc);

        var rh = modelBuilder.Entity<RolloutHost>();
        rh.ToTable("rollout_hosts");
        rh.HasKey(x => x.Id);
        rh.Property(x => x.HostName).HasMaxLength(256).IsRequired();
        rh.Property(x => x.Status).HasConversion<string>().HasMaxLength(32);
        rh.Property(x => x.Error).HasMaxLength(1024);
        rh.Property(x => x.SentAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        rh.Property(x => x.FinishedAtUtc)
            .HasConversion(
                v => v.HasValue ? v.Value.UtcTicks : (long?)null,
                v => v.HasValue ? new DateTimeOffset(v.Value, TimeSpan.Zero) : null);
        rh.HasIndex(x => new { x.RolloutId, x.Stage });
        rh.HasIndex(x => x.HostId);
        rh.HasOne(x => x.Rollout)
            .WithMany(x => x.Hosts)
            .HasForeignKey(x => x.RolloutId)
            .OnDelete(DeleteBehavior.Cascade);
        // SetNull + HostName: история выкатки читается после удаления отозванного хоста.
        rh.HasOne(x => x.Host)
            .WithMany()
            .HasForeignKey(x => x.HostId)
            .OnDelete(DeleteBehavior.SetNull);
    }
}
