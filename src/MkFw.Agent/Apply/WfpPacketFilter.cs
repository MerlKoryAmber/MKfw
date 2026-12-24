using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using static MkFw.Agent.Apply.WfpNative;

namespace MkFw.Agent.Apply;

/// <summary>Свои фильтры в WFP (в тестах — подмена).</summary>
public interface IPacketFilter
{
    /// <summary>Свои фильтры, прочитанные из системы: ключ → содержимое.</summary>
    IReadOnlyDictionary<Guid, WfpFilterSpec> List();

    /// <summary>Заменить весь свой набор одной транзакцией: при ошибке остаётся прежний.</summary>
    void Replace(IReadOnlyList<WfpFilterSpec> filters);

    /// <summary>Снять всё своё.</summary>
    void Clear();
}

/// <summary>
/// Windows Filtering Platform (ADR-0008): постоянные фильтры на входящие соединения, действуют и без агента.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed unsafe class WfpPacketFilter : IPacketFilter
{
    private static readonly Guid ProviderKey = new("5d0f3c1e-8a47-4b92-9e6d-2c71b4f0a810");
    private static readonly Guid SubLayerKey = new("5d0f3c1e-8a47-4b92-9e6d-2c71b4f0a811");

    public IReadOnlyDictionary<Guid, WfpFilterSpec> List()
    {
        using var engine = new Engine();
        return ReadOwn(engine.Handle);
    }

    /// <summary>Число всех фильтров системы (selfcheck, только чтение).</summary>
    public static int CountAll()
    {
        using var engine = new Engine();
        var n = 0;
        ForEach(engine.Handle, _ => n++);
        return n;
    }

    public void Replace(IReadOnlyList<WfpFilterSpec> filters)
    {
        ArgumentNullException.ThrowIfNull(filters);
        using var engine = new Engine();
        engine.InTransaction(h =>
        {
            EnsureProviderAndSubLayer(h);
            var existing = ReadOwn(h);
            var wanted = new HashSet<Guid>();
            for (var i = 0; i < filters.Count; i++)
            {
                wanted.Add(filters[i].Key(i));
            }

            foreach (var key in existing.Keys.Where(k => !wanted.Contains(k)))
            {
                DeleteFilter(h, key);
            }

            for (var i = 0; i < filters.Count; i++)
            {
                if (!existing.ContainsKey(filters[i].Key(i)))
                {
                    AddFilter(h, filters[i], i);
                }
            }
        });
    }

    public void Clear()
    {
        using var engine = new Engine();
        engine.InTransaction(h =>
        {
            foreach (var key in ReadOwn(h).Keys)
            {
                DeleteFilter(h, key);
            }

            var sub = SubLayerKey;
            Check(FwpmSubLayerDeleteByKey0(h, &sub), "удаление слоя", SubLayerNotFound);
            var provider = ProviderKey;
            Check(FwpmProviderDeleteByKey0(h, &provider), "удаление поставщика", ProviderNotFound);
        });
    }

    private static void EnsureProviderAndSubLayer(nint h)
    {
        using var mem = new Arena();
        var providerKey = ProviderKey;
        void* found = null;
        var code = FwpmProviderGetByKey0(h, &providerKey, &found);
        if (code == 0)
        {
            FwpmFreeMemory0(&found);
        }
        else
        {
            Check(code, "чтение поставщика", ProviderNotFound);
            Provider p = default;
            p.Key = ProviderKey;
            p.Name = mem.Text("MK FW");
            p.Flags = Persistent;
            Check(FwpmProviderAdd0(h, &p, null), "создание поставщика");
        }

        var subKey = SubLayerKey;
        code = FwpmSubLayerGetByKey0(h, &subKey, &found);
        if (code == 0)
        {
            FwpmFreeMemory0(&found);
            return;
        }

        Check(code, "чтение слоя", SubLayerNotFound);
        SubLayer s = default;
        s.Key = SubLayerKey;
        s.Name = mem.Text("MK FW");
        s.Flags = Persistent;
        s.ProviderKey = &providerKey;
        s.Weight = 0x8000;
        Check(FwpmSubLayerAdd0(h, &s, null), "создание слоя");
    }

    private static void AddFilter(nint h, WfpFilterSpec spec, int index)
    {
        using var mem = new Arena();
        var conditions = mem.New<Condition>(5);
        uint n = 0;
        if (spec.Loopback)
        {
            conditions[n++] = new Condition
            {
                Field = CondFlags, Match = MatchFlagsAllSet, Value = new Value { Type = TypeUInt32, Data = FlagLoopback },
            };
        }

        if (spec.Protocol is int proto)
        {
            conditions[n++] = new Condition { Field = CondProtocol, Value = new Value { Type = TypeUInt8, Data = (byte)proto } };
        }

        if (spec.PortFrom is int from)
        {
            conditions[n++] = PortCondition(mem, CondLocalPort, from, spec.PortTo ?? from);
        }

        if (spec.RemotePort is int remotePort)
        {
            conditions[n++] = PortCondition(mem, CondRemotePort, remotePort, remotePort);
        }

        if (!string.IsNullOrWhiteSpace(spec.Remote))
        {
            conditions[n++] = AddressCondition(mem, spec.Remote, spec.V6);
        }

        var provider = ProviderKey;
        var weight = mem.New<ulong>();
        *weight = (1UL << 40) - (ulong)index; // выше в списке — больше вес
        var data = Encoding.UTF8.GetBytes(AgentJson.SerializeApi(spec));
        Filter f = default;
        f.Key = spec.Key(index);
        f.Name = mem.Text(spec.Name);
        f.Flags = Persistent;
        f.ProviderKey = &provider;
        f.ProviderData = new Blob { Size = (uint)data.Length, Data = mem.Bytes(data) };
        f.Layer = spec.V6 ? RecvAcceptV6 : RecvAcceptV4;
        f.SubLayer = SubLayerKey;
        f.Weight = new Value { Type = TypeUInt64, Data = (ulong)weight };
        f.ConditionCount = n;
        f.Conditions = conditions;
        f.Action.Type = spec.Allow ? ActionPermit : ActionBlock;
        Check(FwpmFilterAdd0(h, &f, null, out _), "фильтр «" + spec.Name + "»");
    }

    private static Condition PortCondition(Arena mem, Guid field, int from, int to)
    {
        if (from == to)
        {
            return new Condition { Field = field, Value = new Value { Type = TypeUInt16, Data = (ushort)from } };
        }

        var range = mem.New<WfpNative.Range>();
        range->Low = new Value { Type = TypeUInt16, Data = (ushort)from };
        range->High = new Value { Type = TypeUInt16, Data = (ushort)to };
        return new Condition { Field = field, Match = MatchRange, Value = new Value { Type = TypeRange, Data = (ulong)range } };
    }

    private static Condition AddressCondition(Arena mem, string remote, bool v6)
    {
        var parts = remote.Split('/');
        var bits = v6 ? 128 : 32;
        var prefix = bits;
        if (!IPAddress.TryParse(parts[0], out var ip)
            || ip.AddressFamily != (v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork)
            || (parts.Length > 1 && (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > bits)))
        {
            throw new InvalidOperationException("Некорректный адрес правила: " + remote);
        }

        var b = ip.GetAddressBytes();
        if (v6)
        {
            var m6 = mem.New<V6Mask>();
            for (var i = 0; i < 16; i++)
            {
                var keep = Math.Clamp(prefix - (i * 8), 0, 8);
                m6->Address[i] = (byte)(b[i] & (0xFF << (8 - keep)));
            }

            m6->Prefix = (byte)prefix;
            return new Condition { Field = CondRemoteAddress, Value = new Value { Type = TypeV6Mask, Data = (ulong)m6 } };
        }

        var m4 = mem.New<V4Mask>();
        m4->Mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        m4->Address = (((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3]) & m4->Mask;
        return new Condition { Field = CondRemoteAddress, Value = new Value { Type = TypeV4Mask, Data = (ulong)m4 } };
    }

    private static void DeleteFilter(nint h, Guid key) =>
        Check(FwpmFilterDeleteByKey0(h, &key), "удаление фильтра", FilterNotFound);

    private static Dictionary<Guid, WfpFilterSpec> ReadOwn(nint h)
    {
        var own = new Dictionary<Guid, WfpFilterSpec>();
        ForEach(h, p =>
        {
            var f = (Filter*)p;
            if (f->ProviderKey is null || *f->ProviderKey != ProviderKey)
            {
                return;
            }

            WfpFilterSpec? spec = null;
            try
            {
                spec = f->ProviderData.Data is null
                    ? null
                    : AgentJson.DeserializeApi<WfpFilterSpec>(
                        Encoding.UTF8.GetString(f->ProviderData.Data, (int)f->ProviderData.Size));
            }
            catch (System.Text.Json.JsonException)
            {
                // чужая запись под нашим поставщиком — попадёт в список без содержимого и будет снята
            }

            own[f->Key] = spec ?? new WfpFilterSpec { Name = "MKFW ?", Allow = f->Action.Type == ActionPermit };
        });
        return own;
    }

    private static void ForEach(nint h, Action<nint> body)
    {
        Check(FwpmFilterCreateEnumHandle0(h, null, out var e), "список фильтров");
        try
        {
            while (true)
            {
                Filter** entries = null;
                Check(FwpmFilterEnum0(h, e, 500, &entries, out var n), "чтение фильтров");
                try
                {
                    for (var i = 0; i < n; i++)
                    {
                        body((nint)entries[i]);
                    }
                }
                finally
                {
                    if (entries is not null)
                    {
                        FwpmFreeMemory0((void**)&entries);
                    }
                }

                if (n < 500)
                {
                    return;
                }
            }
        }
        finally
        {
            _ = FwpmFilterDestroyEnumHandle0(h, e);
        }
    }

    private static void Check(uint code, string what, uint alsoOk = 0)
    {
        if (code == 0 || code == alsoOk)
        {
            return;
        }

        throw new WfpException(code, code switch
        {
            AccessDenied => "нет прав администратора",
            ServiceNotAvailable or RpcUnavailable => "служба BFE («Служба базовой фильтрации») не работает — правила не действуют",
            _ => $"{what}: ошибка 0x{code:X8}",
        });
    }

    private sealed class Engine : IDisposable
    {
        public nint Handle { get; }

        public Engine()
        {
            Session session = default;
            session.TxnWaitMs = 15_000;
            Check(FwpmEngineOpen0(null, 10, null, &session, out var h), "открытие WFP");
            Handle = h;
        }

        public void InTransaction(Action<nint> body)
        {
            Check(FwpmTransactionBegin0(Handle, 0), "начало транзакции");
            try
            {
                body(Handle);
                Check(FwpmTransactionCommit0(Handle), "запись набора");
            }
            catch
            {
                _ = FwpmTransactionAbort0(Handle);
                throw;
            }
        }

        public void Dispose() => _ = FwpmEngineClose0(Handle);
    }

    /// <summary>Память для структур на время одного вызова.</summary>
    private sealed class Arena : IDisposable
    {
        private readonly List<nint> _blocks = [];

        public T* New<T>(int count = 1)
            where T : unmanaged
        {
            var p = NativeMemory.AllocZeroed((nuint)count, (nuint)sizeof(T));
            _blocks.Add((nint)p);
            return (T*)p;
        }

        public byte* Bytes(byte[] data)
        {
            var p = New<byte>(Math.Max(1, data.Length));
            data.CopyTo(new Span<byte>(p, data.Length));
            return p;
        }

        public char* Text(string text)
        {
            var p = New<char>(text.Length + 1);
            text.CopyTo(new Span<char>(p, text.Length));
            return p;
        }

        public void Dispose()
        {
            foreach (var b in _blocks)
            {
                NativeMemory.Free((void*)b);
            }
        }
    }
}

public sealed class WfpException(uint code, string messageRu) : Exception(messageRu)
{
    public uint Code { get; } = code;
}