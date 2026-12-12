namespace MkFw.Contracts.Apply;

public enum RuleDirection
{
    In,
    Out,
}

public enum RuleAction
{
    Allow,
    Deny,
}

public enum RuleProtocol
{
    Tcp,
    Udp,
    Icmp,
    Any,
}

public enum InboundDefaultKind
{
    /// <summary>Не менять входящие по умолчанию зоны.</summary>
    AsIs,

    /// <summary>Запретить входящие из подсетей интерфейсов хоста.</summary>
    DenyOwnSubnet,

    /// <summary>Запретить входящие отовсюду.</summary>
    DenyEverywhere,
}

public enum ApplyResultStatus
{
    Applied,
    Rejected,
    RolledBack,
    /// <summary>Агент снял все свои правила (переход в «Только наблюдение»).</summary>
    Cleared,
}
