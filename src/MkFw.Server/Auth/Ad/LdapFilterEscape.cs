using System.Text;

namespace MkFw.Server.Auth.Ad;

/// <summary>Экранирование значений для LDAP-фильтра (RFC 4515).</summary>
public static class LdapFilterEscape
{
    public static string Escape(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(value.Length + 8);
        foreach (var ch in value)
        {
            switch (ch)
            {
                case '\\':
                    sb.Append("\\5c");
                    break;
                case '*':
                    sb.Append("\\2a");
                    break;
                case '(':
                    sb.Append("\\28");
                    break;
                case ')':
                    sb.Append("\\29");
                    break;
                case '\0':
                    sb.Append("\\00");
                    break;
                case '/':
                    sb.Append("\\2f");
                    break;
                default:
                    if (ch < 0x20 || ch >= 0x7f)
                    {
                        foreach (var b in Encoding.UTF8.GetBytes(new[] { ch }))
                        {
                            sb.Append('\\');
                            sb.Append(b.ToString("x2"));
                        }
                    }
                    else
                    {
                        sb.Append(ch);
                    }

                    break;
            }
        }

        return sb.ToString();
    }
}
