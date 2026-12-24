using System.Reflection;
using System.Runtime.CompilerServices;
using MkFw.Agent;
using MkFw.Agent.Monitoring;
using MkFw.Contracts.Apply;

namespace MkFw.Tests;

public class AgentSlimDefaultsTests
{
    [Fact]
    public void Поле_не_пришло_остаётся_значение_по_умолчанию()
    {
        var spec = AgentJson.DeserializeApi<List<WindowsFirewallRuleSpec>>(
            """[{"name":"MKFW-1","description":"d","action":"Block","protocol":"TCP"}]""")![0];
        Assert.True(spec.Enabled);
        Assert.Equal("In", spec.Direction);
        Assert.Equal(WindowsFirewallRuleSpec.GroupName, spec.Grouping);
        Assert.Equal(0x7FFFFFFF, spec.Profiles);

        var desired = AgentJson.DeserializeApi<DesiredStateDto>("""{"version":1,"hash":"h","rules":[]}""")!;
        Assert.Equal(2, desired.SchemaVersion);
    }

    /// <summary>Source-gen сбрасывает умолчание init-свойства, если поля нет в JSON: такие свойства — только set.</summary>
    [Fact]
    public void Нет_init_свойств_с_непустым_умолчанием()
    {
        var bad = new List<string>();
        var seen = new HashSet<Type>();
        var queue = new Queue<Type>(AgentJson.RegisteredTypes);
        while (queue.TryDequeue(out var type))
        {
            if (type.IsGenericType)
            {
                foreach (var a in type.GetGenericArguments()) queue.Enqueue(a);
                continue;
            }

            if (type.Namespace?.StartsWith("MkFw.", StringComparison.Ordinal) != true || !type.IsClass || !seen.Add(type)
                || type.GetConstructor(Type.EmptyTypes) is null)
            {
                continue;
            }

            var fresh = Activator.CreateInstance(type)!;
            foreach (var p in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                queue.Enqueue(p.PropertyType);
                var init = p.SetMethod?.ReturnParameter.GetRequiredCustomModifiers().Contains(typeof(IsExternalInit)) == true;
                if (!init || p.IsDefined(typeof(RequiredMemberAttribute)))
                {
                    continue;
                }

                var empty = p.PropertyType.IsValueType ? Activator.CreateInstance(p.PropertyType) : null;
                if (!Equals(p.GetValue(fresh), empty))
                {
                    bad.Add(type.Name + "." + p.Name);
                }
            }
        }

        Assert.True(seen.Count > 20, "проверено типов: " + seen.Count);
        Assert.Empty(bad);
    }

    [Theory]
    [InlineData((ushort)0, true)]
    [InlineData((ushort)1, false)]
    [InlineData((ushort)2, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData("False", true)]
    [InlineData(null, false)]
    public void GpoBoolean_ноль_это_запрет(object? value, bool denied) =>
        Assert.Equal(denied, GpoBoolean.IsDenied(value));
}