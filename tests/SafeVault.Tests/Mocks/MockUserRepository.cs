using Microsoft.Extensions.Configuration;
using SafeVault.Api.Models;

namespace SafeVault.Tests.Mocks;

public class MockUserRepository : SafeVault.Api.Data.UserRepository
{
    private readonly Dictionary<string, User> _users = new();

    public MockUserRepository(IConfiguration config) : base(config)
    {
    }

    public override async Task InitAsync()
    {
        // No-op for mock - no database initialization needed
        await Task.CompletedTask;
    }

    public override async Task CreateUserAsync(string username, string email, string passwordHash, string role)
    {
        if (_users.ContainsKey(username))
            throw new InvalidOperationException("User already exists");

        _users[username] = new User
        {
            Username = username,
            Email = email,
            PasswordHash = passwordHash,
            Role = role
        };
        await Task.CompletedTask;
    }

    public override async Task<User?> GetUserAsync(string username)
    {
        _users.TryGetValue(username, out var user);
        return await Task.FromResult(user);
    }

    public override async Task<bool> UserExistsAsync(string username)
    {
        return await Task.FromResult(_users.ContainsKey(username));
    }

    // Helper method for test setup
    public void AddUser(string username, string email, string passwordHash, string role)
    {
        _users[username] = new User
        {
            Username = username,
            Email = email,
            PasswordHash = passwordHash,
            Role = role
        };
    }

    public void Clear()
    {
        _users.Clear();
    }
}

