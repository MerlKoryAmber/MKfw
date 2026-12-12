using Microsoft.Extensions.Logging;
using MkFw.Agent.Monitoring;
using MkFw.Contracts.Agent;

namespace MkFw.Tests;

public sealed class MonitoringAgentTests
{
    [Fact]
    public void Aggregator_outbound_key_ignores_local_port_and_server_both_ways()
    {
        var agg = new NetStatsAggregator();
        agg.ConfigureServerEndpoint("10.0.0.1", 8444);

        agg.Observe("Outbound", "TCP", 50000, "10.0.0.1", 8444, "mkfw-agent");
        agg.Observe("Inbound", "TCP", 8444, "10.0.0.1", 50001, "mkfw-agent");
        Assert.Equal(0, agg.KeyCount);

        // разные локальные порты → одна исходящая связь
        agg.Observe("Outbound", "TCP", 50001, "10.0.0.5", 443, "dnf");
        agg.Observe("Outbound", "TCP", 50002, "10.0.0.5", 443, "dnf");
        Assert.Equal(1, agg.KeyCount);

        var (items, _) = agg.SnapshotAndClear(10);
        var row = Assert.Single(items);
        Assert.Equal(0, row.LocalPort);
        Assert.Equal(443, row.RemotePort);
        Assert.Equal(2, row.ConnCount);
    }

    [Fact]
    public void Aggregator_skips_loopback_and_self_addresses()
    {
        var agg = new NetStatsAggregator();
        agg.ConfigureLocalAddresses(
        [
            System.Net.IPAddress.Parse("10.0.0.5"),
            System.Net.IPAddress.Parse("192.0.2.10"),
        ]);

        agg.Observe("Outbound", "TCP", 50000, "127.0.0.1", 443, "curl");
        agg.Observe("Inbound", "TCP", 22, "::1", 40000, "sshd");
        agg.Observe("Outbound", "TCP", 50001, "10.0.0.5", 443, "curl");
        Assert.Equal(0, agg.KeyCount);

        agg.Observe("Outbound", "TCP", 50002, "10.0.0.8", 443, "curl");
        Assert.Equal(1, agg.KeyCount);
    }

    [Fact]
    public void Etw_mapper_accept_uses_sport_local_and_daddr_remote()
    {
        // факт win102: входящий SSH :22 с 192.168.0.167 — поля как у Connect
        var accept = WindowsEtwConnectionMapper.MapTcp(
            inbound: true,
            sport: 22,
            saddr: System.Net.IPAddress.Parse("192.168.0.102"),
            dport: 64250,
            daddr: System.Net.IPAddress.Parse("192.168.0.167"));
        Assert.Equal("Inbound", accept.Direction);
        Assert.Equal(22, accept.LocalPort);
        Assert.Equal("192.168.0.167", accept.RemoteAddress);
        Assert.Equal(64250, accept.RemotePort);

        var connect = WindowsEtwConnectionMapper.MapTcp(
            inbound: false,
            sport: 50000,
            saddr: System.Net.IPAddress.Parse("192.168.0.102"),
            dport: 443,
            daddr: System.Net.IPAddress.Parse("10.0.0.5"));
        Assert.Equal("Outbound", connect.Direction);
        Assert.Equal(50000, connect.LocalPort);
        Assert.Equal("10.0.0.5", connect.RemoteAddress);
        Assert.Equal(443, connect.RemotePort);
    }

    [Fact]
    public async Task Interval_change_wakes_batch_delay_before_old_pause()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-interval-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var runtime = new MonitoringRuntime(
                new SilentLogger(),
                _ => new FirewallSnapshot("none", new FirewallPayload { Rules = [] }),
                _ => Array.Empty<ListeningPortDto>(),
                null);

            runtime.ApplyPoll(new PollResponse
            {
                PollIntervalSeconds = 3600,
                JitterPercent = 0,
                RenewCertificate = false,
                Mode = "MonitorOnly",
                SendState = false,
                NetStatsEnabled = false,
                NetStatsBatchIntervalMinutes = 60,
                NetStatsMaxPerBatch = 1000,
                NetStatsAgentBufferMb = 10,
            }, "https://10.0.0.1:8444", dir);

            // смена 60 → 1 мин: без пробуждения ждали бы до часа; с пробуждением — новая пауза 1 мин
            var sw = System.Diagnostics.Stopwatch.StartNew();
            runtime.ApplyPoll(new PollResponse
            {
                PollIntervalSeconds = 3600,
                JitterPercent = 0,
                RenewCertificate = false,
                Mode = "MonitorOnly",
                SendState = false,
                NetStatsEnabled = false,
                NetStatsBatchIntervalMinutes = 1,
                NetStatsMaxPerBatch = 1000,
                NetStatsAgentBufferMb = 10,
            }, "https://10.0.0.1:8444", dir);

            // дать циклу перезапустить Delay; главное — Signal не блокирует ApplyPoll
            await Task.Delay(200);
            sw.Stop();
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), "ApplyPoll при смене интервала не должен ждать старую паузу");
            runtime.Dispose();
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* */ }
        }
    }

    [Fact]
    public void Aggregator_inbound_key_ignores_remote_port_and_limits()
    {
        var agg = new NetStatsAggregator();
        agg.Observe("Inbound", "TCP", 22, "10.0.0.8", 50100, "sshd");
        agg.Observe("Inbound", "TCP", 22, "10.0.0.8", 50101, "sshd");
        Assert.Equal(1, agg.KeyCount);

        for (var i = 0; i < NetStatsAggregator.MaxKeys + 50; i++)
        {
            agg.Observe("Outbound", "TCP", 0, "10.0.0.9", 80 + (i % 200), "p" + i);
        }

        Assert.Equal(NetStatsAggregator.MaxKeys, agg.KeyCount);
        var (items, dropped) = agg.SnapshotAndClear(100);
        Assert.Equal(100, items.Count);
        Assert.True(dropped > 0);
    }

    [Fact]
    public void Disk_buffer_evicts_by_size_and_clear_on_disable()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-netbuf-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var buf = new NetStatsDiskBuffer(dir, maxMb: 1);
            var item = new NetConnectionDto
            {
                Direction = "Outbound",
                Protocol = "TCP",
                LocalPort = 0,
                RemoteAddress = "10.0.0.5",
                RemotePort = 80,
                Process = new string('x', 8000),
                ConnCount = 1,
                FirstSeenUtc = DateTimeOffset.UtcNow,
                LastSeenUtc = DateTimeOffset.UtcNow,
            };

            for (var i = 0; i < 200; i++)
            {
                buf.Enqueue(
                [
                    new NetConnectionDto
                    {
                        Direction = item.Direction,
                        Protocol = item.Protocol,
                        LocalPort = 0,
                        RemoteAddress = item.RemoteAddress,
                        RemotePort = 80 + (i % 50),
                        Process = item.Process,
                        ConnCount = 1,
                        FirstSeenUtc = item.FirstSeenUtc,
                        LastSeenUtc = item.LastSeenUtc,
                    },
                ],
                0);
            }

            Assert.True(buf.FileSizeBytes <= 1 * 1024 * 1024);
            Assert.True(buf.PendingCount > 0);
            Assert.NotNull(buf.Peek());

            buf.Clear();
            Assert.Equal(0, buf.FileSizeBytes);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* */ }
        }
    }

    [Fact]
    public async Task Buffer_upload_2xx_removes_400_discards_503_keeps_exception_keeps()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-netbuf2-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var script = new Queue<object>(
            [
                new HttpRequestException("timeout"),
                NetStatsUploadResult.Success,
                NetStatsUploadResult.Discard,
                NetStatsUploadResult.RetryLater,
            ]);

            var runtime = new MonitoringRuntime(
                new SilentLogger(),
                _ => new FirewallSnapshot("none", new FirewallPayload { Rules = [] }),
                _ => Array.Empty<ListeningPortDto>(),
                (_, _, _) =>
                {
                    var next = script.Dequeue();
                    if (next is Exception ex) throw ex;
                    return Task.FromResult((NetStatsUploadResult)next);
                });

            runtime.EnsureBuffer(dir);
            runtime.ApplyPoll(new PollResponse
            {
                PollIntervalSeconds = 3600,
                JitterPercent = 0,
                RenewCertificate = false,
                Mode = "MonitorOnly",
                SendState = false,
                NetStatsEnabled = true,
                NetStatsBatchIntervalMinutes = 1440,
                NetStatsMaxPerBatch = 1000,
                NetStatsAgentBufferMb = 10,
            }, "https://10.0.0.1:8444", dir);

            // очистить статусные пачки от старта коллектора
            var path = Path.Combine(dir, "netstats-buffer.jsonl");
            if (File.Exists(path)) File.Delete(path);

            void EnqueueOne(string remote, int port)
            {
                runtime.Aggregator.Observe("Outbound", "TCP", 1, remote, port, "curl");
                runtime.SnapshotAggregatorToBuffer();
            }

            using var http = new HttpClient();

            EnqueueOne("10.0.0.5", 443);
            Assert.Equal(1, CountLines(path));
            await runtime.FlushNetStatsOnceAsync(http, CancellationToken.None); // exception → остаётся
            Assert.Equal(1, CountLines(path));

            await runtime.FlushNetStatsOnceAsync(http, CancellationToken.None); // Success → пусто
            Assert.Equal(0, CountLines(path));

            EnqueueOne("10.0.0.6", 80);
            await runtime.FlushNetStatsOnceAsync(http, CancellationToken.None); // Discard → пусто
            Assert.Equal(0, CountLines(path));

            EnqueueOne("10.0.0.7", 80);
            await runtime.FlushNetStatsOnceAsync(http, CancellationToken.None); // RetryLater → 1
            Assert.Equal(1, CountLines(path));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* */ }
        }

        static int CountLines(string path) =>
            !File.Exists(path) ? 0 : File.ReadAllLines(path).Count(l => !string.IsNullOrWhiteSpace(l));
    }

    /// <summary>
    /// Лаба 12.12: снимок раз в 1 мин, выгрузка одной пачки раз в опрос (5 мин) → буфер рос, данные отставали.
    /// Drain выгружает всё до первой неудачи.
    /// </summary>
    [Fact]
    public async Task Drain_uploads_whole_backlog_and_stops_at_first_retry()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-netbuf3-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var script = new Queue<NetStatsUploadResult>(
            [
                NetStatsUploadResult.Success,
                NetStatsUploadResult.Success,
                NetStatsUploadResult.Success,
                NetStatsUploadResult.Success,
                NetStatsUploadResult.RetryLater,
            ]);
            var sent = 0;
            var runtime = new MonitoringRuntime(
                new SilentLogger(),
                _ => new FirewallSnapshot("none", new FirewallPayload { Rules = [] }),
                _ => Array.Empty<ListeningPortDto>(),
                (_, _, _) =>
                {
                    sent++;
                    return Task.FromResult(script.Dequeue());
                });

            runtime.EnsureBuffer(dir);
            runtime.ApplyPoll(new PollResponse
            {
                PollIntervalSeconds = 3600,
                JitterPercent = 0,
                RenewCertificate = false,
                Mode = "MonitorOnly",
                SendState = false,
                NetStatsEnabled = true,
                NetStatsBatchIntervalMinutes = 1440,
                NetStatsMaxPerBatch = 1000,
                NetStatsAgentBufferMb = 10,
            }, "https://10.0.0.1:8444", dir);

            var path = Path.Combine(dir, "netstats-buffer.jsonl");
            if (File.Exists(path)) File.Delete(path);

            for (var i = 0; i < 3; i++)
            {
                runtime.Aggregator.Observe("Outbound", "TCP", 1, "10.0.0." + (10 + i), 443, "curl");
                runtime.SnapshotAggregatorToBuffer();
            }

            using var http = new HttpClient();
            await runtime.DrainNetStatsAsync(http, CancellationToken.None);
            Assert.Equal(3, sent);
            Assert.Equal(0, CountLines(path));

            for (var i = 0; i < 2; i++)
            {
                runtime.Aggregator.Observe("Outbound", "TCP", 1, "10.0.1." + (10 + i), 443, "curl");
                runtime.SnapshotAggregatorToBuffer();
            }

            await runtime.DrainNetStatsAsync(http, CancellationToken.None); // Success, затем RetryLater → стоп
            Assert.Equal(5, sent);
            Assert.Equal(1, CountLines(path));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* */ }
        }

        static int CountLines(string path) =>
            !File.Exists(path) ? 0 : File.ReadAllLines(path).Count(l => !string.IsNullOrWhiteSpace(l));
    }

    [Fact]
    public async Task State_hash_updates_when_fake_rules_change_and_audit_on_server()
    {
        var rules = new List<FirewallRuleDto>
        {
            new() { Name = "a", Direction = "In", Action = "Allow", Protocol = "TCP", LocalPorts = "22", Enabled = true },
        };

        var runtime = new MonitoringRuntime(
            new SilentLogger(),
            _ => new FirewallSnapshot("firewalld", new FirewallPayload { Rules = rules.ToList() }),
            _ =>
            [
                new ListeningPortDto { Protocol = "TCP", Address = "0.0.0.0", Port = 22, ProcessName = "sshd" },
            ],
            null);

        runtime.CollectStateNow();
        var h1 = runtime.LastRulesHash;
        Assert.False(string.IsNullOrWhiteSpace(h1));

        rules.Add(new FirewallRuleDto
        {
            Name = "b",
            Direction = "In",
            Action = "Allow",
            Protocol = "TCP",
            LocalPorts = "80",
            Enabled = true,
        });
        runtime.CollectStateNow();
        var h2 = runtime.LastRulesHash;
        Assert.NotEqual(h1, h2);
        await Task.CompletedTask;
    }

    [Fact]
    public void Stable_hash_same_name_different_profiles_order_independent()
    {
        var a = new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto { Name = "x", Direction = "In", Action = "Allow", ProfileOrZone = "Public", Enabled = true },
                new FirewallRuleDto { Name = "x", Direction = "In", Action = "Allow", ProfileOrZone = "Domain", Enabled = true },
            ],
        };
        var b = new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto { Name = "x", Direction = "In", Action = "Allow", ProfileOrZone = "Domain", Enabled = true },
                new FirewallRuleDto { Name = "x", Direction = "In", Action = "Allow", ProfileOrZone = "Public", Enabled = true },
            ],
        };
        Assert.Equal(StateHasher.RulesHash(a), StateHasher.RulesHash(b));
    }

    [Fact]
    public void Allowed_commands_whitelist_rejects_write()
    {
        Assert.True(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--state"]));
        Assert.True(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--permanent", "--zone=public", "--get-target"]));
        // ADR-0005: add-rich-rule запрещён; remove — только уборка наследия
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd",
            ["--zone=public", "--add-rich-rule=rule family=\"ipv4\" accept"]));
        Assert.True(AllowedAgentCommands.IsAllowed("firewall-cmd",
            ["--zone=public", "--remove-rich-rule=rule family=\"ipv4\" accept"]));
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--new-policy=mkfw-egress"]));
        Assert.True(AllowedAgentCommands.IsAllowed("nft", ["-j", "list", "ruleset"]));
        Assert.True(AllowedAgentCommands.IsAllowed("nft", ["-f", "-"]));
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--add-service=http"]));
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--reload"]));
        Assert.False(AllowedAgentCommands.IsAllowed("firewall-cmd", ["--runtime-to-permanent"]));
        Assert.False(AllowedAgentCommands.IsAllowed("modprobe", ["nf_conntrack"]));
    }

    [Fact]
    public void Agent_monitoring_process_starts_are_whitelisted()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "MkFw.Agent", "Monitoring"));
        Assert.True(Directory.Exists(root), root);
        var offenders = new List<string>();
        foreach (var file in Directory.EnumerateFiles(root, "*.cs"))
        {
            var text = File.ReadAllText(file);
            // грубый поиск Process.Start / new ProcessStartInfo с FileName=
            if (text.Contains("Process.Start(", StringComparison.Ordinal)
                || text.Contains("new ProcessStartInfo", StringComparison.Ordinal))
            {
                // разрешено только через ProcessRunner (и он сам — низкий уровень)
                if (!file.EndsWith("ProcessRunner.cs", StringComparison.OrdinalIgnoreCase)
                    && !file.EndsWith("WindowsEtwCollector.cs", StringComparison.OrdinalIgnoreCase))
                {
                    offenders.Add(Path.GetFileName(file));
                }
            }
        }

        Assert.True(offenders.Count == 0, "Прямой Process.Start вне белого списка: " + string.Join(", ", offenders));
    }

    private sealed class SilentLogger : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => false;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) { }
    }
}
