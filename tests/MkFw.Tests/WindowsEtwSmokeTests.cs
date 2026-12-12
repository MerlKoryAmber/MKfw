using System.Runtime.Versioning;
using MkFw.Agent.Monitoring;
using Microsoft.Extensions.Logging;

namespace MkFw.Tests;

public sealed class WindowsEtwSmokeTests
{
    [SkippableFact]
    [SupportedOSPlatform("windows")]
    public async Task Etw_sees_outbound_https_as_single_connection_key()
    {
        Skip.If(!OperatingSystem.IsWindows(), "не Windows");

        var agg = new NetStatsAggregator();
        using var etw = new WindowsEtwCollector(agg, new SilentLogger());
        Skip.If(!etw.TryStart(), "ETW недоступен: " + (etw.UnavailableReason ?? "нет прав администратора"));

        try
        {
            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
                _ = await http.GetAsync("https://example.com");
            }
            catch
            {
                // сеть может быть закрыта
            }

            await Task.Delay(2500);
            var (items, _) = agg.SnapshotAndClear(500);
            Console.WriteLine($"WINDOWS_ETW_KEYS={items.Count}");
            foreach (var i in items.Take(10))
            {
                Console.WriteLine($"WINDOWS_ETW_SAMPLE={i.Direction}/{i.Protocol}/{i.Process}:{i.RemotePort}");
            }

            Skip.If(items.Count == 0, "ETW сессия поднялась, сетевых событий нет (сеть/фильтр)");

            var httpsOut = items.Where(i =>
                i.Direction == "Outbound"
                && i.Protocol == "TCP"
                && i.RemotePort == 443).ToList();
            if (httpsOut.Count > 0)
            {
                Assert.All(httpsOut, i => Assert.Equal(0, i.LocalPort));
                Assert.Equal(httpsOut.Select(i => i.Process).Distinct().Count(), httpsOut.Count);
            }
        }
        finally
        {
            etw.Stop();
        }
    }

    private sealed class SilentLogger : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => false;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) { }
    }
}
