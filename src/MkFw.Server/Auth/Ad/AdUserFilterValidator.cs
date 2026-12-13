namespace MkFw.Server.Auth.Ad;

/// <summary>Проверка пользовательского LDAP-фильтра AD при сохранении настройки.</summary>
public static class AdUserFilterValidator
{
    /// <summary>null — ок; иначе текст ошибки по-русски.</summary>
    public static string? Validate(string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter))
        {
            return "Укажите LDAP-фильтр пользователя.";
        }

        var value = filter.Trim();
        var placeholderCount = 0;
        var i = 0;
        while (i < value.Length)
        {
            if (value[i] == '{' )
            {
                if (i + 2 < value.Length && value[i + 1] == '0' && value[i + 2] == '}')
                {
                    placeholderCount++;
                    i += 3;
                    continue;
                }

                return "В фильтре допустима только подстановка {0} для логина; другие фигурные скобки запрещены.";
            }

            if (value[i] == '}')
            {
                return "В фильтре допустима только подстановка {0} для логина; другие фигурные скобки запрещены.";
            }

            i++;
        }

        if (placeholderCount != 1)
        {
            return "Фильтр должен содержать ровно одну подстановку {0} для логина.";
        }

        if (!AreParenthesesBalanced(value))
        {
            return "В фильтре несбалансированы скобки.";
        }

        return null;
    }

    /// <summary>Оборачивает фильтр в скобки, если их нет снаружи.</summary>
    public static string EnsureWrapped(string filter)
    {
        var value = filter.Trim();
        if (value.Length >= 2 && value[0] == '(' && value[^1] == ')' && AreParenthesesBalanced(value))
        {
            // уже обёрнут целиком, если внешняя пара покрывает всю строку
            var depth = 0;
            for (var i = 0; i < value.Length; i++)
            {
                if (value[i] == '(')
                {
                    depth++;
                }
                else if (value[i] == ')')
                {
                    depth--;
                    if (depth == 0 && i < value.Length - 1)
                    {
                        return "(" + value + ")";
                    }
                }
            }

            return value;
        }

        return "(" + value + ")";
    }

    private static bool AreParenthesesBalanced(string value)
    {
        var depth = 0;
        foreach (var ch in value)
        {
            if (ch == '(')
            {
                depth++;
            }
            else if (ch == ')')
            {
                depth--;
                if (depth < 0)
                {
                    return false;
                }
            }
        }

        return depth == 0;
    }
}
