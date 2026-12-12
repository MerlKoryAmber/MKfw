namespace MkFw.Server.Users;

public sealed class UserValidationException : Exception
{
    public UserValidationException(string message) : base(message)
    {
    }
}
