using Microsoft.Data.Sqlite;
using SafeVault.Api.Models;

namespace SafeVault.Api.Data;

public class UserRepository(IConfiguration config)
{

    private readonly string _cs = config.GetConnectionString("Default")!;

    public virtual async Task InitAsync()
    {
        await using var conn = new SqliteConnection(_cs);
        await conn.OpenAsync();

        var cmd = conn.CreateCommand();
        cmd.CommandText = """
        CREATE TABLE IF NOT EXISTS Users (
            UserID INTEGER PRIMARY KEY AUTOINCREMENT,
            Username TEXT NOT NULL UNIQUE,
            Email TEXT,
            PasswordHash TEXT,
            Role TEXT
        );
        """;
        await cmd.ExecuteNonQueryAsync();
    }

    public virtual async Task CreateUserAsync(string username, string email, string passwordHash, string role)
    {
        await using var conn = new SqliteConnection(_cs);
        await conn.OpenAsync();

        var cmd = conn.CreateCommand();
        cmd.CommandText = """
        INSERT INTO Users (Username, Email, PasswordHash, Role)
        VALUES ($u, $e, $p, $r)
        """;

        cmd.Parameters.AddWithValue("$u", username);
        cmd.Parameters.AddWithValue("$e", email);
        cmd.Parameters.AddWithValue("$p", passwordHash);
        cmd.Parameters.AddWithValue("$r", role);
        await cmd.ExecuteNonQueryAsync();
    }

    public virtual async Task<User?> GetUserAsync(string username)
    {
        await using var conn = new SqliteConnection(_cs);
        await conn.OpenAsync();

        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM Users WHERE Username=$u";
        cmd.Parameters.AddWithValue("$u", username);

        await using var reader = await cmd.ExecuteReaderAsync();
        if (!await reader.ReadAsync()) return null;

        return new User
        {
            Username = reader["Username"].ToString()!,
            Email = reader["Email"]?.ToString(),
            PasswordHash = reader["PasswordHash"].ToString()!,
            Role = reader["Role"]?.ToString() ?? "user"
        };
    }

    public virtual async Task<bool> UserExistsAsync(string username)
    {
        await using var conn = new SqliteConnection(_cs);
        await conn.OpenAsync();

        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(1) FROM Users WHERE Username = $u";
        cmd.Parameters.AddWithValue("$u", username);

        var result = await cmd.ExecuteScalarAsync();
        return Convert.ToInt32(result) > 0;
    }

    // Synchronous methods for backward compatibility (deprecated)
    [Obsolete("Use InitAsync instead")]
    public void Init()
    {
        InitAsync().GetAwaiter().GetResult();
    }

    [Obsolete("Use CreateUserAsync instead")]
    public void CreateUser(string username, string email, string passwordHash, string role)
    {
        CreateUserAsync(username, email, passwordHash, role).GetAwaiter().GetResult();
    }

    [Obsolete("Use GetUserAsync instead")]
    public User? GetUser(string username)
    {
        return GetUserAsync(username).GetAwaiter().GetResult();
    }

    [Obsolete("Use UserExistsAsync instead")]
    public bool UserExists(string username)
    {
        return UserExistsAsync(username).GetAwaiter().GetResult();
    }
}
