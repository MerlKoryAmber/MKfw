using MkFw.Agent.Monitoring;
using System.Runtime.Versioning;

namespace MkFw.Agent.Apply;

/// <summary>Уборка правил группы MKFW в файрволе Windows: до 0.16.0 набор ставился туда (ADR-0008).</summary>
[SupportedOSPlatform("windows")]
public static class LegacyWindowsRules
{
    public static void Remove()
    {
        var policy = NetFwCom.CreatePolicy();
        try
        {
            var names = new List<string>();
            var collection = policy.Rules;
            try
            {
                NetFwCom.ForEachRule(collection, rule =>
                {
                    try
                    {
                        if (string.Equals(rule.Grouping, WfpRuleSet.GroupName, StringComparison.Ordinal)
                            && !string.IsNullOrWhiteSpace(rule.Name))
                        {
                            names.Add(rule.Name);
                        }
                    }
                    catch
                    {
                        // правило без читаемых полей — не наше
                    }
                });

                foreach (var name in names)
                {
                    collection.Remove(name);
                }
            }
            finally
            {
                NetFwCom.Release(collection);
            }
        }
        finally
        {
            NetFwCom.Release(policy);
        }
    }

    /// <summary>Число правил файрвола Windows (selfcheck, только чтение).</summary>
    public static int CountAll()
    {
        var policy = NetFwCom.CreatePolicy();
        try
        {
            var rules = policy.Rules;
            try
            {
                return rules.Count;
            }
            finally
            {
                NetFwCom.Release(rules);
            }
        }
        finally
        {
            NetFwCom.Release(policy);
        }
    }
}