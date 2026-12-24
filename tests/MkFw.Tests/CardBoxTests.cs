using MkFw.Contracts.Apply;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

/// <summary>Большой бокс карточки и действия над отмеченными хостами.</summary>
public sealed class CardBoxTests(MkFwWebApplicationFactory factory) : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly string Components = Path.GetFullPath(Path.Combine(
        AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "MkFw.Server", "Components"));

    private const string Window = "class=\"(modal-backdrop|card-form)\"";

    [Fact]
    public void Каждое_окно_закрывается_по_Esc()
    {
        // без data-esc у верхнего окна Esc закрыл бы карточку под ним
        var files = Directory.GetFiles(Components, "*.razor", SearchOption.AllDirectories)
            .Select(f => (Name: Path.GetFileName(f), Text: File.ReadAllText(f)))
            .Select(f => (f.Name, Text: Regex.Replace(f.Text, @"@\*.*?\*@|/\*.*?\*/", "", RegexOptions.Singleline)))
            .Where(f => Regex.IsMatch(f.Text, Window))
            .ToList();
        var bad = files
            .Where(f => Regex.Matches(f.Text, Window).Count > Regex.Matches(f.Text, @"\bdata-esc\b").Count)
            .Select(f => f.Name)
            .ToList();
        Assert.Empty(bad);
        Assert.True(files.Count >= 11, "окон найдено: " + files.Count);
    }

    [Theory]
    [InlineData("Hosts.razor")]
    [InlineData("Groups.razor")]
    [InlineData("Policies.razor")]
    public void Карточка_открывается_боксом(string page) =>
        Assert.Contains("<CardBox ", File.ReadAllText(Path.Combine(Components, "Pages", page)), StringComparison.Ordinal);

    [Fact]
    public async Task Добавление_в_группу_сохраняет_участников_и_отсекает_чужую_ОС()
    {
        var a = await AddHostAsync(OsFamily.Linux);
        var b = await AddHostAsync(OsFamily.Linux);
        var win = await AddHostAsync(OsFamily.Windows);
        var gone = await AddHostAsync(OsFamily.Linux, h => h.IsRevoked = true);
        await using var scope = factory.Services.CreateAsyncScope();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var g = await groups.CreateAsync(Draft(OsFamily.Linux, [a]), "admin", UserRole.Admin);

        Assert.Equal(new HostGroupAddResult(1, 1, 1, 1), await groups.AddHostsAsync(g.Id, [a, b, win, gone, b], "admin", UserRole.Admin));
        Assert.Equal(new[] { a, b }.ToHashSet(), (await groups.GetAsync(g.Id))!.StaticHostIds.ToHashSet());

        // другой администратор убрал хост — та же вкладка добавляет его снова
        await using (var other = factory.Services.CreateAsyncScope())
        {
            await other.ServiceProvider.GetRequiredService<MkFwDbContext>().HostGroupMembers.Where(m => m.HostId == b).ExecuteDeleteAsync();
        }

        Assert.Equal(1, (await groups.AddHostsAsync(g.Id, [b], "admin", UserRole.Admin)).Added);

        var reader = "ro-" + Guid.NewGuid().ToString("N")[..6];
        await scope.ServiceProvider.GetRequiredService<IUserService>()
            .CreateAsync("admin", UserRole.Admin, reader, "Ro", UserRole.ReadOnly, "Passw0rd!");
        await Assert.ThrowsAsync<PanelAccessException>(() => groups.AddHostsAsync(g.Id, [a], reader, UserRole.ReadOnly));
    }

    [Theory]
    [InlineData(HostMode.MonitorOnly)]
    [InlineData(HostMode.Enforce)]
    public async Task Явный_режим_снимает_наследование_даже_если_совпал_с_прежним(HostMode mode)
    {
        var id = await AddHostAsync(OsFamily.Linux, h => { h.Mode = mode; h.ModeInherited = true; });
        await using var scope = factory.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<HostApplyService>().SetModeAsync(id, mode, "admin", UserRole.Admin);
        var h = await scope.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking().SingleAsync(x => x.Id == id);
        Assert.False(h.ModeInherited);
        Assert.Equal(mode == HostMode.Enforce ? ApplyStatus.Pending : ApplyStatus.PendingClear, h.ApplyStatus);
    }

    [Fact]
    public async Task Тег_не_ставится_отозванному_и_не_считается()
    {
        var a = await AddHostAsync(OsFamily.Linux);
        var gone = await AddHostAsync(OsFamily.Linux, h => h.IsRevoked = true);
        await using var scope = factory.Services.CreateAsyncScope();
        Assert.Equal(1, await scope.ServiceProvider.GetRequiredService<HostTagService>().AddBulkAsync([a, gone], "box-tag", "admin", UserRole.Admin));
    }

    [Fact]
    public void Переключение_правила_не_теряет_объекты()
    {
        // без AddressObjectId разрешение «одному адресу» стало бы разрешением всем
        var tab = File.ReadAllText(Path.Combine(Components, "Pages", "HostApplyTab.razor"));
        var toggle = tab[tab.IndexOf("Task ToggleEnabledAsync", StringComparison.Ordinal)..];
        toggle = toggle[..toggle.IndexOf("Apply.UpdateRuleAsync", StringComparison.Ordinal)];
        Assert.Contains("ServiceObjectId = r.ServiceObjectId", toggle, StringComparison.Ordinal);
        Assert.Contains("AddressObjectId = r.AddressObjectId", toggle, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Группа_по_ОС_не_сужается_добавлением_хоста()
    {
        var a = await AddHostAsync(OsFamily.Linux);
        await using var scope = factory.Services.CreateAsyncScope();
        var groups = scope.ServiceProvider.GetRequiredService<HostGroupService>();
        var g = await groups.CreateAsync(Draft(OsFamily.Linux, []), "admin", UserRole.Admin);

        await Assert.ThrowsAsync<InvalidOperationException>(() => groups.AddHostsAsync(g.Id, [a], "admin", UserRole.Admin));
        Assert.Empty((await groups.GetAsync(g.Id))!.StaticHostIds);
    }

    /// <summary>Настройка «Входящие: как есть» на Windows: по умолчанию ничего, иначе предупреждение или отказ.</summary>
    [Fact]
    public async Task Windows_как_есть_ведёт_себя_по_настройке()
    {
        var win = await AddHostAsync(OsFamily.Windows);
        var next = await AddHostAsync(OsFamily.Linux);
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            db.HostStates.Add(new HostState
            {
                HostId = win,
                Backend = "WindowsFirewall",
                RulesHash = "",
                PortsHash = "",
                PortsJson = """[{"protocol":"TCP","address":"0.0.0.0","port":445},{"protocol":"TCP","address":"127.0.0.1","port":5555}]""",
                RulesJson = JsonSerializer.Serialize(
                    new FirewallPayload { DetailJson = """{"profiles":{"Domain":{"enabled":true},"Public":{"enabled":false}}}""" },
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)),
            });
            await db.SaveChangesAsync();
        }

        async Task SetAsync(string value)
        {
            await using var scope = factory.Services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<ISettingsService>()
                .SetAsync(SettingRegistry.ApplyWindowsAsIsKey, value, "admin", UserRole.Admin);
        }

        async Task<IReadOnlyList<string>> WarningsAsync()
        {
            await using var scope = factory.Services.CreateAsyncScope();
            return (await scope.ServiceProvider.GetRequiredService<HostApplyService>().PreviewAsync(win)).Warnings;
        }

        // по умолчанию — только про включённый файрвол Windows
        Assert.Contains("включён (Домен)", Assert.Single(await WarningsAsync()), StringComparison.Ordinal);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => SetAsync("иначе"));
        try
        {
            await SetAsync(WindowsAsIsBehavior.Warn);
            var ports = (await WarningsAsync())[1];
            Assert.Contains("TCP 445", ports, StringComparison.Ordinal);
            Assert.DoesNotContain("5555", ports, StringComparison.Ordinal);

            await SetAsync(WindowsAsIsBehavior.Require);
            await using (var scope = factory.Services.CreateAsyncScope())
            {
                var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    apply.SetModeAsync(win, HostMode.Enforce, "admin", UserRole.Admin));
                // отказ одному хосту не сохраняется вместе со следующим; Linux настройка не касается
                await apply.SetModeAsync(next, HostMode.Enforce, "admin", UserRole.Admin);
            }

            await using (var check = factory.Services.CreateAsyncScope())
            {
                var hosts = check.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking();
                Assert.Equal(HostMode.MonitorOnly, (await hosts.SingleAsync(h => h.Id == win)).Mode);
                Assert.Equal(HostMode.Enforce, (await hosts.SingleAsync(h => h.Id == next)).Mode);
            }

            await using var ok = factory.Services.CreateAsyncScope();
            var again = ok.ServiceProvider.GetRequiredService<HostApplyService>();
            await again.SetInboundDefaultAsync(win, InboundDefault.DenyEverywhere, "admin", UserRole.Admin);
            await again.SetModeAsync(win, HostMode.Enforce, "admin", UserRole.Admin);
        }
        finally
        {
            await SetAsync(WindowsAsIsBehavior.None);
        }
    }
    /// <summary>Сессия панели живёт долго: второе «Применить» в ней обязано снова отдать набор агенту.</summary>
    [Fact]
    public async Task Повторное_применение_в_той_же_сессии_доходит_до_агента()
    {
        var id = await AddHostAsync(OsFamily.Linux);
        await using var panel = factory.Services.CreateAsyncScope();
        var apply = panel.ServiceProvider.GetRequiredService<HostApplyService>();

        async Task AgentSaysAsync(string status, long version, string? error = null)
        {
            await using var agent = factory.Services.CreateAsyncScope();
            await agent.ServiceProvider.GetRequiredService<HostApplyService>()
                .AcceptApplyResultAsync(id, new ApplyResultRequest { Version = version, Status = status, Error = error });
        }

        async Task<ApplyStatus> StatusAsync()
        {
            await using var check = factory.Services.CreateAsyncScope();
            return (await check.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking()
                .SingleAsync(h => h.Id == id)).ApplyStatus;
        }

        await apply.SetModeAsync(id, HostMode.Enforce, "admin", UserRole.Admin);
        await AgentSaysAsync(nameof(ApplyResultStatus.Applied), 1);
        Assert.Equal(ApplyStatus.Applied, await StatusAsync());

        await apply.RequestApplyAsync(id, "admin", UserRole.Admin);
        Assert.Equal(ApplyStatus.Pending, await StatusAsync());
        await using (var agent = factory.Services.CreateAsyncScope())
        {
            Assert.Equal(2, (await agent.ServiceProvider.GetRequiredService<HostApplyService>().GetDesiredAsync(id))?.Version);
        }

        // снятие не удалось — поручение остаётся, пока агент не ответит «Снято»
        await AgentSaysAsync(nameof(ApplyResultStatus.Applied), 2);
        await apply.SetModeAsync(id, HostMode.MonitorOnly, "admin", UserRole.Admin);
        await AgentSaysAsync(nameof(ApplyResultStatus.Rejected), 2, "BFE не работает");
        Assert.Equal(ApplyStatus.PendingClear, await StatusAsync());
        await AgentSaysAsync(nameof(ApplyResultStatus.Cleared), 2);
        Assert.Equal(ApplyStatus.Cleared, await StatusAsync());

        // снятие удалило набор в другом контексте — включить снова в той же сессии
        await apply.SetModeAsync(id, HostMode.Enforce, "admin", UserRole.Admin);
        Assert.Equal(ApplyStatus.Pending, await StatusAsync());

        async Task<DesiredStateDto> DesiredAsync()
        {
            await using var agent = factory.Services.CreateAsyncScope();
            return (await agent.ServiceProvider.GetRequiredService<HostApplyService>().GetDesiredAsync(id))!;
        }

        // другая сессия применила другой набор, эта возвращает прежний: агент получает прежний, а не чужой
        var mine = (await DesiredAsync()).Hash;
        await using (var other = factory.Services.CreateAsyncScope())
        {
            var second = other.ServiceProvider.GetRequiredService<HostApplyService>();
            await second.SetInboundDefaultAsync(id, InboundDefault.DenyEverywhere, "admin", UserRole.Admin);
            await second.RequestApplyAsync(id, "admin", UserRole.Admin);
        }

        Assert.NotEqual(mine, (await DesiredAsync()).Hash);
        await apply.SetInboundDefaultAsync(id, InboundDefault.AsIs, "admin", UserRole.Admin);
        await apply.RequestApplyAsync(id, "admin", UserRole.Admin);
        Assert.Equal(mine, (await DesiredAsync()).Hash);
    }

    private static HostGroupDraft Draft(OsFamily os, IReadOnlyList<Guid> hosts) =>
        new("box-" + Guid.NewGuid().ToString("N")[..8], null, 0, os, null, null, null, null, hosts, []);

    private async Task<Guid> AddHostAsync(OsFamily os, Action<Host>? tweak = null)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var id = Guid.NewGuid();
        var host = new Host
        {
            Id = id,
            MachineId = "m-" + id.ToString("N"),
            Hostname = "box-" + id.ToString("N")[..6],
            OsFamily = os,
            OsName = os.ToString(),
            OsVersion = "1",
            IpAddresses = "[\"10.0.0.9\"]",
            AgentVersion = "0.15.0",
            EnrolledAtUtc = DateTimeOffset.UtcNow,
            LastSeenAtUtc = DateTimeOffset.UtcNow,
            Mode = HostMode.MonitorOnly,
            InboundDefault = InboundDefault.AsIs,
        };
        tweak?.Invoke(host);
        db.Hosts.Add(host);
        await db.SaveChangesAsync();
        return id;
    }
}