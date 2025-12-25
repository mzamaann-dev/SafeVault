using Microsoft.AspNetCore.Mvc;
using SafeVault.Api.Data;
using SafeVault.Api.DTO;
using SafeVault.Api.Security;

namespace SafeVault.Api.Controllers;

[ApiController]
[Route("api/users")]
public class UserController(UserRepository repo, ILogger<UserController> logger) : ControllerBase
{

    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterRequest req)
    {
        if (req == null)
            return BadRequest(new { error = "Request body is required" });

        if (!ModelState.IsValid)
            return BadRequest(new { error = "Invalid input", details = ModelState });

        // Validate email format
        if (!InputSanitizer.IsValidEmail(req.Email))
            return BadRequest(new { error = "Invalid email format" });

        if (await repo.UserExistsAsync(req.Username))
            return Conflict(new { error = "User already exists" });

        // Validate password strength
        if (!PasswordValidator.IsValid(req.Password, out var passwordError))
            return BadRequest(new { error = "Password validation failed", details = passwordError });

        // Prevent privilege escalation - only allow "user" role for registration
        var role = "user";
        if (!string.IsNullOrWhiteSpace(req.Role) && req.Role.ToLower() != "user")
        {
            logger.LogWarning("Privilege escalation attempt detected. User: {Username}, Attempted role: {Role}", req.Username, req.Role);
            return BadRequest(new { error = "Invalid role. Only 'user' role can be assigned during registration." });
        }

        try
        {
            var hash = PasswordHasher.Hash(req.Password);
            await repo.CreateUserAsync(req.Username, req.Email, hash, role);
            logger.LogInformation("User {Username} registered successfully", req.Username);
            return Ok(new { message = "User created successfully" });
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Error creating user {Username}", req.Username);
            return StatusCode(500, new { error = "An error occurred while creating the user" });
        }
    }
}

public record UserRequest(string Username, string Email);
