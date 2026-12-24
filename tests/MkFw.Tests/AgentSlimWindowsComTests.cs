using System.Runtime.InteropServices;
using MkFw.Agent.Apply;
using MkFw.Agent.Monitoring;

namespace MkFw.Tests;

public class AgentSlimWindowsComTests
{
    private const int EFail = unchecked((int)0x80004005);

    [Fact]
    public void Сбой_посреди_перебора_правил_исключение_а_не_неполный_список()
    {
        var seen = 0;
        Assert.ThrowsAny<Exception>(() =>
            NetFwCom.ForEachRule(new FakeRules(EFail), _ => seen++));
        Assert.Equal(1, seen);
    }

    [Fact]
    public void Конец_списка_правил_без_ошибки()
    {
        var seen = 0;
        NetFwCom.ForEachRule(new FakeRules(1), _ => seen++);
        Assert.Equal(1, seen);
    }

    [SkippableFact]
    public void Карта_служб_Windows_содержит_работающую_службу()
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        if (!OperatingSystem.IsWindows()) return;
        var map = WindowsServiceMap.LoadPidMap();
        Assert.Contains(map.Values, v => string.Equals(v, "EventLog", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Отдаёт одно правило, затем заданный код.</summary>
    private sealed class FakeRules(int afterFirst) : INetFwRules, IEnumVARIANT
    {
        private int _n;
        public int Count => 2;
        public void Add(INetFwRule rule) => throw new NotSupportedException();
        public void Remove(string name) => throw new NotSupportedException();
        public INetFwRule Item(string name) => throw new NotSupportedException();
        public object _NewEnum => this;

        public int Next(int celt, out object rgVar, out int pceltFetched)
        {
            if (_n++ == 0)
            {
                rgVar = new FakeRule();
                pceltFetched = 1;
                return 0;
            }

            rgVar = null!;
            pceltFetched = 0;
            return afterFirst;
        }

        public int Skip(int celt) => 0;
        public void Reset() { }
        public void Clone(out IEnumVARIANT ppEnum) => ppEnum = this;
    }

    private sealed class FakeRule : INetFwRule
    {
        public string Name { get; set; } = "r";
        public string Description { get; set; } = "";
        public string ApplicationName { get; set; } = "";
        public string serviceName { get; set; } = "";
        public int Protocol { get; set; }
        public string LocalPorts { get; set; } = "";
        public string RemotePorts { get; set; } = "";
        public string LocalAddresses { get; set; } = "";
        public string RemoteAddresses { get; set; } = "";
        public string IcmpTypesAndCodes { get; set; } = "";
        public int Direction { get; set; }
        public object Interfaces { get; set; } = "";
        public string InterfaceTypes { get; set; } = "";
        public bool Enabled { get; set; }
        public string Grouping { get; set; } = "";
        public int Profiles { get; set; }
        public bool EdgeTraversal { get; set; }
        public int Action { get; set; }
    }
}