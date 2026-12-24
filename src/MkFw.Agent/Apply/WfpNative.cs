using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace MkFw.Agent.Apply;

/// <summary>Структуры и вызовы fwpuclnt.dll (fwpmtypes.h, fwptypes.h), x64.</summary>
[SupportedOSPlatform("windows")]
internal static unsafe class WfpNative
{
    public const uint Persistent = 1;
    public const uint ActionBlock = 0x1001;
    public const uint ActionPermit = 0x1002;

    public const uint TypeUInt8 = 1;
    public const uint TypeUInt16 = 2;
    public const uint TypeUInt32 = 3;
    public const uint TypeUInt64 = 4;
    public const uint TypeV4Mask = 0x100;
    public const uint TypeV6Mask = 0x101;
    public const uint TypeRange = 0x102;

    public const uint MatchEqual = 0;
    public const uint MatchRange = 5;
    public const uint MatchFlagsAllSet = 6;
    public const uint FlagLoopback = 1;

    public const uint AccessDenied = 5;
    public const uint ServiceNotAvailable = 0x6D9;
    public const uint RpcUnavailable = 0x6BA;
    public const uint FilterNotFound = 0x80320003;
    public const uint ProviderNotFound = 0x80320005;
    public const uint SubLayerNotFound = 0x80320007;

    public static readonly Guid RecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid RecvAcceptV6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");
    public static readonly Guid CondProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid CondLocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid CondRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid CondRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid CondFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");

    [StructLayout(LayoutKind.Sequential)]
    public struct Value { public uint Type; public ulong Data; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Blob { public uint Size; public byte* Data; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Session
    {
        public Guid Key; public char* Name; public char* Description; public uint Flags; public uint TxnWaitMs;
        public uint ProcessId; public void* Sid; public char* UserName; public int KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Provider
    {
        public Guid Key; public char* Name; public char* Description; public uint Flags; public Blob Data; public char* ServiceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SubLayer
    {
        public Guid Key; public char* Name; public char* Description; public uint Flags; public Guid* ProviderKey;
        public Blob Data; public ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Condition { public Guid Field; public uint Match; public Value Value; }

    [StructLayout(LayoutKind.Sequential)]
    public struct FilterAction { public uint Type; public Guid Callout; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Filter
    {
        public Guid Key; public char* Name; public char* Description; public uint Flags; public Guid* ProviderKey;
        public Blob ProviderData; public Guid Layer; public Guid SubLayer; public Value Weight; public uint ConditionCount;
        public Condition* Conditions; public FilterAction Action; public ulong Context1; public ulong Context2;
        public Guid* Reserved; public ulong Id; public Value EffectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Range { public Value Low; public Value High; }

    [StructLayout(LayoutKind.Sequential)]
    public struct V4Mask { public uint Address; public uint Mask; }

    [StructLayout(LayoutKind.Sequential)]
    public struct V6Mask { public fixed byte Address[16]; public byte Prefix; }

    private const string Dll = "fwpuclnt.dll";

    [DllImport(Dll)] public static extern uint FwpmEngineOpen0(char* server, uint auth, void* identity, Session* session, out nint engine);
    [DllImport(Dll)] public static extern uint FwpmEngineClose0(nint engine);
    [DllImport(Dll)] public static extern uint FwpmTransactionBegin0(nint engine, uint flags);
    [DllImport(Dll)] public static extern uint FwpmTransactionCommit0(nint engine);
    [DllImport(Dll)] public static extern uint FwpmTransactionAbort0(nint engine);
    [DllImport(Dll)] public static extern uint FwpmProviderAdd0(nint engine, Provider* provider, void* sd);
    [DllImport(Dll)] public static extern uint FwpmProviderGetByKey0(nint engine, Guid* key, void** provider);
    [DllImport(Dll)] public static extern uint FwpmProviderDeleteByKey0(nint engine, Guid* key);
    [DllImport(Dll)] public static extern uint FwpmSubLayerAdd0(nint engine, SubLayer* subLayer, void* sd);
    [DllImport(Dll)] public static extern uint FwpmSubLayerGetByKey0(nint engine, Guid* key, void** subLayer);
    [DllImport(Dll)] public static extern uint FwpmSubLayerDeleteByKey0(nint engine, Guid* key);
    [DllImport(Dll)] public static extern uint FwpmFilterAdd0(nint engine, Filter* filter, void* sd, out ulong id);
    [DllImport(Dll)] public static extern uint FwpmFilterDeleteByKey0(nint engine, Guid* key);
    [DllImport(Dll)] public static extern uint FwpmFilterCreateEnumHandle0(nint engine, void* template, out nint handle);
    [DllImport(Dll)] public static extern uint FwpmFilterEnum0(nint engine, nint handle, uint requested, Filter*** entries, out uint returned);
    [DllImport(Dll)] public static extern uint FwpmFilterDestroyEnumHandle0(nint engine, nint handle);
    [DllImport(Dll)] public static extern void FwpmFreeMemory0(void** memory);
}