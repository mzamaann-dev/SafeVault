using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using SafeVault.Api.Services;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace SafeVault.Api.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController(AuthService auth, IConfiguration config, ILogger<AuthController> logger) : ControllerBase
{
    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest req)
    {
        if (req == null || string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password))
            return BadRequest(new { error = "Username and password are required" });

        var (success, role) = await auth.AuthenticateAsync(req.Username, req.Password);
        if (!success)
        {
            logger.LogWarning("Failed login attempt for username: {Username}", req.Username);
            return Unauthorized(new { error = "Invalid username or password" });
        }

        var claims = new[]
        {
            new Claim(ClaimTypes.Name, req.Username),
            new Claim(ClaimTypes.Role, role)
        };

        var issuer = config["Jwt:Issuer"] ?? "SafeVault";
        var audience = config["Jwt:Audience"] ?? "SafeVault";
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config["JwtKey"]!));
        var token = new JwtSecurityToken(
            issuer: issuer,
            audience: audience,
            claims: claims,
            expires: DateTime.UtcNow.AddHours(1),
            signingCredentials: new SigningCredentials(key, SecurityAlgorithms.HmacSha256));

        logger.LogInformation("User {Username} logged in successfully", req.Username);
        return Ok(new { token = new JwtSecurityTokenHandler().WriteToken(token) });
    }

    [Authorize(Roles = "admin")]
    [HttpGet("admin")]
    public IActionResult AdminOnly()
    {
        return Ok("Welcome Admin");
    }

}



public record LoginRequest(string Username, string Password);
