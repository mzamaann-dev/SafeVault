using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SafeVault.Api.Data;
using SafeVault.Tests.Mocks;

namespace SafeVault.Tests;

public class TestWebApplicationFactory : WebApplicationFactory<Program>
{
    private MockUserRepository? _mockRepository;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        
        builder.ConfigureAppConfiguration(config =>
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Default"] = "Data Source=:memory:;Cache=Shared",
                ["JwtKey"] = "TestJwtKey_Must_Be_At_Least_32_Characters_Long_For_Testing!",
                ["Jwt:Issuer"] = "SafeVault",
                ["Jwt:Audience"] = "SafeVault"
            });
        });

        builder.ConfigureServices(services =>
        {
            // Remove the existing UserRepository registration
            var descriptor = services.SingleOrDefault(d => d.ServiceType == typeof(UserRepository));
            if (descriptor != null)
            {
                services.Remove(descriptor);
            }

            // Register mock repository - create a single instance per factory
            services.AddScoped<UserRepository>(sp =>
            {
                if (_mockRepository == null)
                {
                    var config = new ConfigurationBuilder()
                        .AddInMemoryCollection(new Dictionary<string, string?>
                        {
                            ["ConnectionStrings:Default"] = "Data Source=:memory:"
                        })
                        .Build();
                    _mockRepository = new MockUserRepository(config);
                }
                return _mockRepository;
            });
        });
    }

    public MockUserRepository GetMockRepository()
    {
        if (_mockRepository == null)
        {
            using var scope = Services.CreateScope();
            _mockRepository = (MockUserRepository)scope.ServiceProvider.GetRequiredService<UserRepository>();
        }
        return _mockRepository;
    }

    public async Task InitializeDatabaseAsync()
    {
        // No-op for mocks - database initialization not needed
        await Task.CompletedTask;
    }

    protected override void Dispose(bool disposing)
    {
        _mockRepository?.Clear();
        base.Dispose(disposing);
    }
}
