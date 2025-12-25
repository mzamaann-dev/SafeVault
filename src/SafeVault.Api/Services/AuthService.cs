using SafeVault.Api.Data;
using SafeVault.Api.Security;

namespace SafeVault.Api.Services;

public class AuthService(UserRepository repo)
{
    public async Task<(bool Success, string Role)> AuthenticateAsync(string username, string password)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            return (false, string.Empty);

        var user = await repo.GetUserAsync(username);
        if (user == null || string.IsNullOrEmpty(user.PasswordHash))
            return (false, string.Empty);

        var isValid = PasswordHasher.Verify(password, user.PasswordHash);
        var role = user.Role ?? "user";
        return (isValid, role);
    }

    [Obsolete("Use AuthenticateAsync instead")]
    public bool Authenticate(string username, string password, out string role)
    {
        var result = AuthenticateAsync(username, password).GetAwaiter().GetResult();
        role = result.Role;
        return result.Success;
    }
}
