using System.Text.RegularExpressions;

namespace SafeVault.Api.Security;

public static class PasswordValidator
{
    private const int MinLength = 8;
    private const int MaxLength = 128;

    public static bool IsValid(string password, out string error)
    {
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(password))
        {
            error = "Password cannot be empty";
            return false;
        }

        if (password.Length < MinLength)
        {
            error = $"Password must be at least {MinLength} characters long";
            return false;
        }

        if (password.Length > MaxLength)
        {
            error = $"Password must not exceed {MaxLength} characters";
            return false;
        }

        if (!HasUpperCase(password))
        {
            error = "Password must contain at least one uppercase letter";
            return false;
        }

        if (!HasLowerCase(password))
        {
            error = "Password must contain at least one lowercase letter";
            return false;
        }

        if (!HasDigit(password))
        {
            error = "Password must contain at least one digit";
            return false;
        }

        if (!HasSpecialCharacter(password))
        {
            error = "Password must contain at least one special character";
            return false;
        }

        return true;
    }

    private static bool HasUpperCase(string password) =>
        password.Any(char.IsUpper);

    private static bool HasLowerCase(string password) =>
        password.Any(char.IsLower);

    private static bool HasDigit(string password) =>
        password.Any(char.IsDigit);

    private static bool HasSpecialCharacter(string password) =>
        password.Any(ch => !char.IsLetterOrDigit(ch) && !char.IsWhiteSpace(ch));
}

