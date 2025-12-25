using System.Net;
using System.Text.RegularExpressions;

namespace SafeVault.Api.Security;

public static partial class InputSanitizer
{
    public static string Sanitize(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        var sanitized = HtmlRegex().Replace(input, string.Empty);
        sanitized = SqlRegex().Replace(sanitized, string.Empty);

        return WebUtility.HtmlEncode(sanitized.Trim());
    }

    public static bool IsValidEmail(string email) =>
        EmailRegex().IsMatch(email);

    [GeneratedRegex(@"<.*?>")]
    private static partial Regex HtmlRegex();

    [GeneratedRegex(@"[;'""]")]
    private static partial Regex SqlRegex();

    [GeneratedRegex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$")]
    private static partial Regex EmailRegex();
}
