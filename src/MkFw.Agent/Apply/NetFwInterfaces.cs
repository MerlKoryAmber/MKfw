using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace MkFw.Agent.Apply;

/// <summary>
/// COM firewall API. GUID, порядок методов и типы — type library FirewallAPI.dll
/// (дамп 24.12.2026 МСК), ProgID реестра HNetCfg.FwPolicy2 / HNetCfg.FwRule,
/// сверка IID/CLSID с опубликованным netfw.h
/// (github.com/getlantern/winfirewall/blob/master/netfw.h). Windows SDK на машине сборки нет.
/// INetFwRule3 в том netfw.h нет — IID взят из type library этой машины.
/// CLSID: NetFwPolicy2 {E2B3C97F-6AE1-41AC-817A-F6F92166D7DD}, NetFwRule {2C5BC43E-3369-4C33-AB0C-BE9469677AF4}.
/// </summary>
public static class NetFwCom
{
    public static readonly Guid ClsidPolicy2 = new("E2B3C97F-6AE1-41AC-817A-F6F92166D7DD");
    public static readonly Guid ClsidRule = new("2C5BC43E-3369-4C33-AB0C-BE9469677AF4");

    private static readonly Guid IidPolicy2 = new("98325047-C671-4174-8D81-DEFCD3F03186");
    private static readonly Guid IidRule = new("AF230D27-BABA-4E42-ACED-F524F22CFCE2");
    private const uint ClsctxInprocServer = 1;

    /// <summary>REGDB_E_CLASSNOTREG: компонента файрвола на этой Windows нет.</summary>
    public const int ClassNotRegistered = unchecked((int)0x80040154);

    [SupportedOSPlatform("windows")]
    public static INetFwPolicy2 CreatePolicy() =>
        Create<INetFwPolicy2>(ClsidPolicy2, IidPolicy2, "HNetCfg.FwPolicy2");

    [SupportedOSPlatform("windows")]
    public static INetFwRule CreateRule() =>
        Create<INetFwRule>(ClsidRule, IidRule, "HNetCfg.FwRule");

    [SupportedOSPlatform("windows")]
    private static T Create<T>(Guid clsid, Guid iid, string name)
    {
        var hr = CoCreateInstance(in clsid, IntPtr.Zero, ClsctxInprocServer, in iid, out var ptr);
        if (hr != 0 || ptr == IntPtr.Zero)
        {
            throw new COMException(name + " недоступен (HRESULT 0x" + hr.ToString("X8") + ")", hr);
        }

        try
        {
            return (T)Marshal.GetObjectForIUnknown(ptr);
        }
        finally
        {
            Marshal.Release(ptr);
        }
    }

    [DllImport("ole32.dll")]
    private static extern int CoCreateInstance(
        in Guid rclsid,
        IntPtr pUnkOuter,
        uint dwClsContext,
        in Guid riid,
        out IntPtr ppv);

    public static void ForEachRule(INetFwRules rules, Action<INetFwRule> action)
    {
        var enumerator = (IEnumVARIANT)rules._NewEnum;
        try
        {
            while (true)
            {
                var hr = enumerator.Next(1, out var obj, out var fetched);
                if (hr < 0)
                {
                    // сбой посреди списка — не «конец»: иначе неполный список сойдёт за полный
                    Marshal.ThrowExceptionForHR(hr);
                }

                if (hr != 0 || fetched != 1)
                {
                    break;
                }

                try
                {
                    if (obj is INetFwRule rule)
                    {
                        action(rule);
                    }
                }
                finally
                {
                    Release(obj);
                }
            }
        }
        finally
        {
            Release(enumerator);
        }
    }

    public static void Release(object? com)
    {
        if (com is null || !OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            if (Marshal.IsComObject(com))
            {
                Marshal.FinalReleaseComObject(com);
            }
        }
        catch
        {
            // RCW уже освобождён
        }
    }
}

[ComImport]
[Guid("00020404-0000-0000-C000-000000000046")]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IEnumVARIANT
{
    [PreserveSig]
    int Next(int celt, [MarshalAs(UnmanagedType.Struct)] out object rgVar, out int pceltFetched);

    [PreserveSig]
    int Skip(int celt);

    void Reset();

    void Clone(out IEnumVARIANT ppEnum);
}

[ComImport]
[Guid("98325047-C671-4174-8D81-DEFCD3F03186")]
[InterfaceType(ComInterfaceType.InterfaceIsDual)]
public interface INetFwPolicy2
{
    int CurrentProfileTypes { get; }

    [return: MarshalAs(UnmanagedType.VariantBool)]
    bool get_FirewallEnabled(int profileType);

    void set_FirewallEnabled(int profileType, [MarshalAs(UnmanagedType.VariantBool)] bool enabled);

    [return: MarshalAs(UnmanagedType.Struct)]
    object get_ExcludedInterfaces(int profileType);

    void set_ExcludedInterfaces(int profileType, [MarshalAs(UnmanagedType.Struct)] object interfaces);

    [return: MarshalAs(UnmanagedType.VariantBool)]
    bool get_BlockAllInboundTraffic(int profileType);

    void set_BlockAllInboundTraffic(int profileType, [MarshalAs(UnmanagedType.VariantBool)] bool block);

    [return: MarshalAs(UnmanagedType.VariantBool)]
    bool get_NotificationsDisabled(int profileType);

    void set_NotificationsDisabled(int profileType, [MarshalAs(UnmanagedType.VariantBool)] bool disabled);

    [return: MarshalAs(UnmanagedType.VariantBool)]
    bool get_UnicastResponsesToMulticastBroadcastDisabled(int profileType);

    void set_UnicastResponsesToMulticastBroadcastDisabled(int profileType, [MarshalAs(UnmanagedType.VariantBool)] bool disabled);

    INetFwRules Rules { get; }

    object ServiceRestriction { [return: MarshalAs(UnmanagedType.IDispatch)] get; }

    void EnableRuleGroup(int profileTypesBitmask, [MarshalAs(UnmanagedType.BStr)] string group, [MarshalAs(UnmanagedType.VariantBool)] bool enable);

    [return: MarshalAs(UnmanagedType.VariantBool)]
    bool IsRuleGroupEnabled(int profileTypesBitmask, [MarshalAs(UnmanagedType.BStr)] string group);

    void RestoreLocalFirewallDefaults();

    int get_DefaultInboundAction(int profileType);

    void set_DefaultInboundAction(int profileType, int action);

    int get_DefaultOutboundAction(int profileType);

    void set_DefaultOutboundAction(int profileType, int action);

    [return: MarshalAs(UnmanagedType.VariantBool)]
    bool get_IsRuleGroupCurrentlyEnabled([MarshalAs(UnmanagedType.BStr)] string group);

    int LocalPolicyModifyState { get; }
}

[ComImport]
[Guid("9C4C6277-5027-441E-AFAE-CA1F542DA009")]
[InterfaceType(ComInterfaceType.InterfaceIsDual)]
public interface INetFwRules
{
    int Count { get; }

    void Add(INetFwRule rule);

    void Remove([MarshalAs(UnmanagedType.BStr)] string name);

    INetFwRule Item([MarshalAs(UnmanagedType.BStr)] string name);

    [DispId(-4)]
    object _NewEnum { [return: MarshalAs(UnmanagedType.IUnknown)] get; }
}

[ComImport]
[Guid("AF230D27-BABA-4E42-ACED-F524F22CFCE2")]
[InterfaceType(ComInterfaceType.InterfaceIsDual)]
public interface INetFwRule
{
    string Name { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string Description { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string ApplicationName { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string serviceName { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    int Protocol { get; set; }
    string LocalPorts { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string RemotePorts { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string LocalAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string RemoteAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string IcmpTypesAndCodes { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    int Direction { get; set; }
    object Interfaces { [return: MarshalAs(UnmanagedType.Struct)] get; [param: MarshalAs(UnmanagedType.Struct)] set; }
    string InterfaceTypes { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    bool Enabled { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
    string Grouping { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    int Profiles { get; set; }
    bool EdgeTraversal { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
    int Action { get; set; }
}

/// <summary>INetFwRule3 целиком (vtable INetFwRule + Rule2 + Rule3), без наследования ComImport.</summary>
[ComImport]
[Guid("B21563FF-D696-4222-AB46-4E89B73AB34A")]
[InterfaceType(ComInterfaceType.InterfaceIsDual)]
public interface INetFwRule3
{
    string Name { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string Description { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string ApplicationName { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string serviceName { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    int Protocol { get; set; }
    string LocalPorts { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string RemotePorts { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string LocalAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string RemoteAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string IcmpTypesAndCodes { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    int Direction { get; set; }
    object Interfaces { [return: MarshalAs(UnmanagedType.Struct)] get; [param: MarshalAs(UnmanagedType.Struct)] set; }
    string InterfaceTypes { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    bool Enabled { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
    string Grouping { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    int Profiles { get; set; }
    bool EdgeTraversal { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
    int Action { get; set; }
    int EdgeTraversalOptions { get; set; }
    string LocalAppPackageId { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string LocalUserOwner { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string LocalUserAuthorizedList { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string RemoteUserAuthorizedList { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    string RemoteMachineAuthorizedList { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
    int SecureFlags { get; set; }
}
