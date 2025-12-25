using System.Net;
using System.Net.Http.Json;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;

namespace SafeVault.Tests.Controllers;

[TestFixture]
public class AuthControllerTests
{
    private HttpClient _client = null!;
    private TestWebApplicationFactory _factory = null!;
    private const string ValidPassword = "ValidPass123!";

    [SetUp]
    public void Setup()
    {
        _factory = new TestWebApplicationFactory();
        _client = _factory.CreateClient();

        // Setup mock repository with admin user
        var mockRepo = _factory.GetMockRepository();
        var hash = SafeVault.Api.Security.PasswordHasher.Hash(ValidPassword);
        mockRepo.AddUser("admin", "admin@test.com", hash, "admin");
    }

    [TearDown]
    public void TearDown()
    {
        _client?.Dispose();
        _factory?.Dispose();
    }

    [Test]
    public async Task Login_With_Valid_Credentials_Should_Return_Token()
    {
        var response = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            username = "admin",
            password = ValidPassword
        });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await response.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        body.Should().ContainKey("token");
        body!["token"].Should().NotBeNullOrEmpty();
    }

    [Test]
    public async Task Login_With_Invalid_Password_Should_Fail()
    {
        var response = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            username = "admin",
            password = "WrongPassword123!"
        });

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        var body = await response.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        body.Should().ContainKey("error");
    }

    [Test]
    public async Task Login_With_Invalid_Username_Should_Fail()
    {
        var response = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            username = "nonexistent",
            password = ValidPassword
        });

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task Login_With_Empty_Credentials_Should_Fail()
    {
        var response = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            username = "",
            password = ""
        });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Test]
    public async Task Admin_Endpoint_Should_Reject_Non_Admin()
    {
        // Setup mock repository with normal user
        var mockRepo = _factory.GetMockRepository();
        var hash = SafeVault.Api.Security.PasswordHasher.Hash(ValidPassword);
        mockRepo.AddUser("user", "user@test.com", hash, "user");

        var login = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            username = "user",
            password = ValidPassword
        });

        var token = (await login.Content.ReadFromJsonAsync<Dictionary<string, string>>())!["token"];
        _client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);

        var adminCall = await _client.GetAsync("/api/auth/admin");
        adminCall.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Test]
    public async Task Admin_Endpoint_Should_Allow_Admin()
    {
        var login = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            username = "admin",
            password = ValidPassword
        });

        var token = (await login.Content.ReadFromJsonAsync<Dictionary<string, string>>())!["token"];
        _client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);

        var adminCall = await _client.GetAsync("/api/auth/admin");
        adminCall.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Test]
    public async Task Admin_Endpoint_Without_Token_Should_Fail()
    {
        var adminCall = await _client.GetAsync("/api/auth/admin");
        adminCall.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }
}
