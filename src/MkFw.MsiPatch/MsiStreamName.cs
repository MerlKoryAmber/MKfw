namespace MkFw.MsiPatch;

/// <summary>
/// Имена потоков в MSI: 64-символьный алфавит <c>0-9A-Za-z._</c>, пары → U+3800+,
/// одиночный → U+4800+, таблицы — префикс U+4840 (Wine <c>encode_streamname</c>).
/// </summary>
public static class MsiStreamName
{
    public const char TablePrefix = '\u4840';
    private const int PairBase = 0x3800;
    private const int SingleBase = 0x4800;

    public static string Encode(string logicalName, bool asTable)
    {
        ArgumentNullException.ThrowIfNull(logicalName);
        var chars = new List<char>(logicalName.Length + 1);
        if (asTable)
        {
            chars.Add(TablePrefix);
        }

        var i = 0;
        while (i < logicalName.Length)
        {
            var ch = logicalName[i];
            var mime = Utf2Mime(ch);
            if (mime >= 0)
            {
                var encoded = SingleBase + mime;
                if (i + 1 < logicalName.Length)
                {
                    var nextMime = Utf2Mime(logicalName[i + 1]);
                    if (nextMime >= 0)
                    {
                        encoded = PairBase + mime + (nextMime << 6);
                        i += 2;
                        chars.Add((char)encoded);
                        continue;
                    }
                }

                chars.Add((char)encoded);
                i++;
                continue;
            }

            chars.Add(ch);
            i++;
        }

        return new string(chars.ToArray());
    }

    public static string Decode(string encodedName)
    {
        ArgumentNullException.ThrowIfNull(encodedName);
        var chars = new List<char>(encodedName.Length * 2);
        foreach (var ch in encodedName)
        {
            if (ch is >= (char)PairBase and < TablePrefix)
            {
                if (ch >= SingleBase)
                {
                    chars.Add(Mime2Utf(ch - SingleBase));
                }
                else
                {
                    var v = ch - PairBase;
                    chars.Add(Mime2Utf(v & 0x3F));
                    chars.Add(Mime2Utf((v >> 6) & 0x3F));
                }
            }
            else
            {
                chars.Add(ch);
            }
        }

        return new string(chars.ToArray());
    }

    /// <summary>Логическое имя без префикса таблицы U+4840.</summary>
    public static string DecodeLogical(string encodedName)
    {
        var decoded = Decode(encodedName);
        return decoded.Length > 0 && decoded[0] == TablePrefix ? decoded[1..] : decoded;
    }

    public static bool IsStringPoolStream(string encodedOrLogical)
    {
        var logical = DecodeLogical(encodedOrLogical);
        return logical is "_StringPool" or "_StringData";
    }

    private static int Utf2Mime(char x) => x switch
    {
        >= '0' and <= '9' => x - '0',
        >= 'A' and <= 'Z' => x - 'A' + 10,
        >= 'a' and <= 'z' => x - 'a' + 10 + 26,
        '.' => 10 + 26 + 26,
        '_' => 10 + 26 + 26 + 1,
        _ => -1,
    };

    private static char Mime2Utf(int x) => x switch
    {
        < 10 => (char)('0' + x),
        < 10 + 26 => (char)('A' + (x - 10)),
        < 10 + 26 + 26 => (char)('a' + (x - 10 - 26)),
        10 + 26 + 26 => '.',
        _ => '_',
    };
}
