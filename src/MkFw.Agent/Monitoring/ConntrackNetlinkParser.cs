using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace MkFw.Agent.Monitoring;

/// <summary>Разбор сообщений conntrack netlink (NEW/DESTROY) из байтовых фикстур.</summary>
public static class ConntrackNetlinkParser
{
    // nfnetlink / ctnetlink attribute types (упрощённо)
    public const ushort CtaTupleOrig = 1;
    public const ushort CtaTupleReply = 2;
    public const ushort CtaTupleIp = 1;
    public const ushort CtaTupleProto = 2;
    public const ushort CtaIpV4Src = 1;
    public const ushort CtaIpV4Dst = 2;
    public const ushort CtaIpV6Src = 3;
    public const ushort CtaIpV6Dst = 4;
    public const ushort CtaProtoNum = 1;
    public const ushort CtaProtoSrcPort = 2;
    public const ushort CtaProtoDstPort = 3;

    public const byte IpProtoTcp = 6;
    public const byte IpProtoUdp = 17;

    public sealed record ConntrackEvent(
        bool IsDestroy,
        string Protocol,
        IPAddress Src,
        int SrcPort,
        IPAddress Dst,
        int DstPort);

    /// <summary>
    /// Разбор одного netlink-сообщения: nlmsghdr + nfgenmsg + nested CTA attrs.
    /// Минимальный формат для тестов и реального recv.
    /// </summary>
    public static bool TryParseMessage(ReadOnlySpan<byte> message, out ConntrackEvent? evt)
    {
        evt = null;
        if (message.Length < 16 + 4) // nlmsghdr(16) + nfgenmsg(4)
        {
            return false;
        }

        var nlLen = BinaryPrimitives.ReadUInt32LittleEndian(message);
        var nlType = BinaryPrimitives.ReadUInt16LittleEndian(message[4..]);
        if (nlLen < 20 || nlLen > message.Length)
        {
            return false;
        }

        // NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_*
        var msgType = (byte)(nlType & 0xff);
        // 0 = NEW, 2 = DESTROY (ipctnl_msg_types)
        var isDestroy = msgType == 2;

        var attrs = message.Slice(20, (int)nlLen - 20);
        if (!TryFindTuple(attrs, CtaTupleOrig, out var proto, out var src, out var sport, out var dst, out var dport))
        {
            return false;
        }

        evt = new ConntrackEvent(isDestroy, proto, src, sport, dst, dport);
        return true;
    }

    /// <summary>Сборка тестового сообщения NEW с IPv4 TCP.</summary>
    public static byte[] BuildTestMessageV4(
        bool destroy,
        byte proto,
        IPAddress src,
        ushort srcPort,
        IPAddress dst,
        ushort dstPort)
    {
        var tuple = BuildTupleV4(proto, src, srcPort, dst, dstPort);
        var ctaTuple = NestAttr(CtaTupleOrig, tuple);
        var payload = new byte[4 + ctaTuple.Length]; // nfgenmsg
        // nfgenmsg: family=AF_INET, version=0, res_id=0
        payload[0] = (byte)AddressFamily.InterNetwork;
        Buffer.BlockCopy(ctaTuple, 0, payload, 4, ctaTuple.Length);

        var nlType = (ushort)((1 << 8) | (destroy ? 2 : 0)); // NFNL_SUBSYS_CTNETLINK=1
        var total = 16 + payload.Length;
        var msg = new byte[total];
        BinaryPrimitives.WriteUInt32LittleEndian(msg, (uint)total);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(4), nlType);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(6), 0); // flags
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(8), 1); // seq
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(12), 0); // pid
        Buffer.BlockCopy(payload, 0, msg, 16, payload.Length);
        return msg;
    }

    private static byte[] BuildTupleV4(byte proto, IPAddress src, ushort srcPort, IPAddress dst, ushort dstPort)
    {
        var ip = NestAttr(CtaTupleIp,
            Concat(
                Attr(CtaIpV4Src, src.GetAddressBytes()),
                Attr(CtaIpV4Dst, dst.GetAddressBytes())));
        var portSrc = new byte[2];
        var portDst = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(portSrc, srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(portDst, dstPort);
        var protoAttr = NestAttr(CtaTupleProto,
            Concat(
                Attr(CtaProtoNum, [proto]),
                Attr(CtaProtoSrcPort, portSrc),
                Attr(CtaProtoDstPort, portDst)));
        return Concat(ip, protoAttr);
    }

    private static bool TryFindTuple(
        ReadOnlySpan<byte> attrs,
        ushort wantType,
        out string protocol,
        out IPAddress src,
        out int srcPort,
        out IPAddress dst,
        out int dstPort)
    {
        protocol = "Other";
        src = IPAddress.None;
        dst = IPAddress.None;
        srcPort = 0;
        dstPort = 0;

        var offset = 0;
        while (offset + 4 <= attrs.Length)
        {
            var len = BinaryPrimitives.ReadUInt16LittleEndian(attrs[offset..]);
            var type = BinaryPrimitives.ReadUInt16LittleEndian(attrs[(offset + 2)..]);
            if (len < 4 || offset + len > attrs.Length)
            {
                break;
            }

            var payload = attrs.Slice(offset + 4, len - 4);
            if ((type & 0x3fff) == wantType)
            {
                return TryParseTuplePayload(payload, out protocol, out src, out srcPort, out dst, out dstPort);
            }

            offset += Align(len);
        }

        return false;
    }

    private static bool TryParseTuplePayload(
        ReadOnlySpan<byte> nested,
        out string protocol,
        out IPAddress src,
        out int srcPort,
        out IPAddress dst,
        out int dstPort)
    {
        protocol = "Other";
        src = IPAddress.Any;
        dst = IPAddress.Any;
        srcPort = 0;
        dstPort = 0;
        byte proto = 0;
        var offset = 0;
        while (offset + 4 <= nested.Length)
        {
            var len = BinaryPrimitives.ReadUInt16LittleEndian(nested[offset..]);
            var type = (ushort)(BinaryPrimitives.ReadUInt16LittleEndian(nested[(offset + 2)..]) & 0x3fff);
            if (len < 4 || offset + len > nested.Length)
            {
                break;
            }

            var payload = nested.Slice(offset + 4, len - 4);
            if (type == CtaTupleIp)
            {
                ParseIpNested(payload, out src, out dst);
            }
            else if (type == CtaTupleProto)
            {
                ParseProtoNested(payload, out proto, out srcPort, out dstPort);
            }

            offset += Align(len);
        }

        protocol = proto switch
        {
            IpProtoTcp => "TCP",
            IpProtoUdp => "UDP",
            1 => "ICMP",
            _ => "Other",
        };
        return !src.Equals(IPAddress.Any) || !dst.Equals(IPAddress.Any);
    }

    private static void ParseIpNested(ReadOnlySpan<byte> nested, out IPAddress src, out IPAddress dst)
    {
        src = IPAddress.Any;
        dst = IPAddress.Any;
        var offset = 0;
        while (offset + 4 <= nested.Length)
        {
            var len = BinaryPrimitives.ReadUInt16LittleEndian(nested[offset..]);
            var type = (ushort)(BinaryPrimitives.ReadUInt16LittleEndian(nested[(offset + 2)..]) & 0x3fff);
            if (len < 4 || offset + len > nested.Length) break;
            var payload = nested.Slice(offset + 4, len - 4);
            if (type == CtaIpV4Src && payload.Length >= 4)
            {
                src = new IPAddress(payload[..4]);
            }
            else if (type == CtaIpV4Dst && payload.Length >= 4)
            {
                dst = new IPAddress(payload[..4]);
            }
            else if (type == CtaIpV6Src && payload.Length >= 16)
            {
                src = new IPAddress(payload[..16]);
            }
            else if (type == CtaIpV6Dst && payload.Length >= 16)
            {
                dst = new IPAddress(payload[..16]);
            }

            offset += Align(len);
        }
    }

    private static void ParseProtoNested(ReadOnlySpan<byte> nested, out byte proto, out int srcPort, out int dstPort)
    {
        proto = 0;
        srcPort = 0;
        dstPort = 0;
        var offset = 0;
        while (offset + 4 <= nested.Length)
        {
            var len = BinaryPrimitives.ReadUInt16LittleEndian(nested[offset..]);
            var type = (ushort)(BinaryPrimitives.ReadUInt16LittleEndian(nested[(offset + 2)..]) & 0x3fff);
            if (len < 4 || offset + len > nested.Length) break;
            var payload = nested.Slice(offset + 4, len - 4);
            if (type == CtaProtoNum && payload.Length >= 1)
            {
                proto = payload[0];
            }
            else if (type == CtaProtoSrcPort && payload.Length >= 2)
            {
                srcPort = BinaryPrimitives.ReadUInt16BigEndian(payload);
            }
            else if (type == CtaProtoDstPort && payload.Length >= 2)
            {
                dstPort = BinaryPrimitives.ReadUInt16BigEndian(payload);
            }

            offset += Align(len);
        }
    }

    private static byte[] Attr(ushort type, byte[] data)
    {
        var len = 4 + data.Length;
        var aligned = Align(len);
        var buf = new byte[aligned];
        BinaryPrimitives.WriteUInt16LittleEndian(buf, (ushort)len);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(2), type);
        Buffer.BlockCopy(data, 0, buf, 4, data.Length);
        return buf;
    }

    private static byte[] NestAttr(ushort type, byte[] data) =>
        Attr((ushort)(type | 0x8000), data); // NLA_F_NESTED

    private static byte[] Concat(params byte[][] parts)
    {
        var len = parts.Sum(p => p.Length);
        var buf = new byte[len];
        var o = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, buf, o, p.Length);
            o += p.Length;
        }

        return buf;
    }

    private static int Align(int len) => (len + 3) & ~3;
}
