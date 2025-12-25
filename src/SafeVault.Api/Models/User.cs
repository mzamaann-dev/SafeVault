namespace SafeVault.Api.Models;

public class User
{
    public string Username { get; set; } = default!;
    public string? Email { get; set; }
    public string PasswordHash { get; set; } = default!;
    public string Role { get; set; } = "user";
}
