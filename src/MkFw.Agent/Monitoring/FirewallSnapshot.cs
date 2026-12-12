using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

public sealed record FirewallSnapshot(string Backend, FirewallPayload Firewall);
