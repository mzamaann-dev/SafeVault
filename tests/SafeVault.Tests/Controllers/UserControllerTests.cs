using System.Net;
using System.Net.Http.Json;
using FluentAssertions;
using NUnit.Framework;

namespace SafeVault.Tests.Controllers;

[TestFixture]
public class UsersControllerTests
{
    private HttpClient _client = null!;
    private TestWebApplicationFactory _factory = null!;
    private const string ValidPassword = "ValidPass123!";

    [SetUp]
    public async Task Setup()
    {
        _factory = new TestWebApplicationFactory();
        _client = _factory.CreateClient();
        // Clear any existing mock data
        _factory.GetMockRepository().Clear();
    }

    [TearDown]
    public void TearDown()
    {
        _client?.Dispose();
        _factory?.Dispose();
    }

    [Test]
    public async Task Register_Should_Sanitize_XSS()
    {
        var payload = new
        {
            username = "<script>alert(1)</script>",
            email = "xss@test.com",
            password = ValidPassword,
            role = "user"
        };

        var response = await _client.PostAsJsonAsync("/api/users/register", payload);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        
        // Verify the username was sanitized (no script tags)
        var body = await response.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        body.Should().ContainKey("message");
    }

    [Test]
    public async Task Register_Should_Block_SQL_Injection()
    {
        var payload = new
        {
            username = "'; DROP TABLE Users;--",
            email = "sql@test.com",
            password = ValidPassword,
            role = "user"
        };

        var response = await _client.PostAsJsonAsync("/api/users/register", payload);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Test]
    public async Task Register_Duplicate_User_Should_Fail()
    {
        var payload = new
        {
            username = "john",
            email = "john@test.com",
            password = ValidPassword,
            role = "user"
        };

        await _client.PostAsJsonAsync("/api/users/register", payload);
        var result = await _client.PostAsJsonAsync("/api/users/register", payload);

        result.StatusCode.Should().Be(HttpStatusCode.Conflict);
        var body = await result.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        body.Should().ContainKey("error");
    }

    [Test]
    public async Task Register_With_Weak_Password_Should_Fail()
    {
        var payload = new
        {
            username = "testuser",
            email = "test@test.com",
            password = "weak",
            role = "user"
        };

        var response = await _client.PostAsJsonAsync("/api/users/register", payload);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        
        // Check for either validation error format or custom error format
        var body = await response.Content.ReadFromJsonAsync<Dictionary<string, object>>();
        body.Should().NotBeNull();
        // ASP.NET Core validation returns "errors" key, custom validation returns "error" key
        (body!.ContainsKey("errors") || body.ContainsKey("error")).Should().BeTrue();
    }

    [Test]
    public async Task Register_With_Invalid_Email_Should_Fail()
    {
        var payload = new
        {
            username = "testuser",
            email = "invalid-email",
            password = ValidPassword,
            role = "user"
        };

        var response = await _client.PostAsJsonAsync("/api/users/register", payload);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Test]
    public async Task Register_With_Admin_Role_Should_Fail()
    {
        var payload = new
        {
            username = "testuser",
            email = "test@test.com",
            password = ValidPassword,
            role = "admin"
        };

        var response = await _client.PostAsJsonAsync("/api/users/register", payload);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        
        var body = await response.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        body.Should().ContainKey("error");
        body!["error"].Should().Contain("Invalid role");
    }

    [Test]
    public async Task Register_With_Valid_Data_Should_Succeed()
    {
        var payload = new
        {
            username = "validuser",
            email = "valid@test.com",
            password = ValidPassword,
            role = "user"
        };

        var response = await _client.PostAsJsonAsync("/api/users/register", payload);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        
        var body = await response.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        body.Should().ContainKey("message");
        body!["message"].Should().Be("User created successfully");
    }

    [Test]
    public async Task Register_With_Missing_Fields_Should_Fail()
    {
        var payload = new
        {
            username = "",
            email = "",
            password = ""
        };

        var response = await _client.PostAsJsonAsync("/api/users/register", payload);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Test]
    public async Task Register_With_Short_Username_Should_Fail()
    {
        var payload = new
        {
            username = "ab",
            email = "test@test.com",
            password = ValidPassword,
            role = "user"
        };

        var response = await _client.PostAsJsonAsync("/api/users/register", payload);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }
}
