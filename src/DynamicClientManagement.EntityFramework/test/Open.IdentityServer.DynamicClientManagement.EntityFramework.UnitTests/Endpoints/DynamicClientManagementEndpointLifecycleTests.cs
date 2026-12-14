// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Configuration;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.DbContexts;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Services;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.EntityFramework.DbContexts;
using Open.IdentityServer.EntityFramework.Storage;
using Open.IdentityServer.Services;
using Open.IdentityServer.Stores;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.UnitTests.Endpoints;

public class DynamicClientManagementEndpointLifecycleTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task registration_should_round_trip_through_the_ef_client_and_token_stores(bool failRevocation)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var configurationConnection = new SqliteConnection("Data Source=:memory:;Foreign Keys=True");
        await using var tokenConnection = new SqliteConnection("Data Source=:memory:");
        await configurationConnection.OpenAsync(cancellationToken);
        await tokenConnection.OpenAsync(cancellationToken);

        await using var host = factory.WithWebHostBuilder(builder => builder.ConfigureLogging(logging => logging.ClearProviders())
            .ConfigureServices(services =>
        {
            services.PostConfigure<DynamicClientManagementOptions>(options => options.EnableClientDeletion = true);
            services.AddSingleton(Mock.Of<ITelemetryService>());
            services.AddConfigurationDbContext(options => options.ConfigureDbContext = db => db.UseSqlite(configurationConnection));
            services.AddDynamicClientManagementStore();
            services.AddDynamicClientManagementTokenStore(options => options.UseSqlite(tokenConnection));
        }));

        using (var setupScope = host.Services.CreateScope())
        {
            await setupScope.ServiceProvider.GetRequiredService<ConfigurationDbContext>()
                .Database.EnsureCreatedAsync(cancellationToken);
            await setupScope.ServiceProvider.GetRequiredService<DynamicClientManagementTokenDbContext>()
                .Database.EnsureCreatedAsync(cancellationToken);
        }

        using var http = host.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
        using var post = await http.PostAsJsonAsync("/connect/register", new RegisterRequestDTO
        {
            GrantTypes = ["client_credentials"],
            ClientName = "EF round-trip client",
            PostLogoutRedirectUris = ["https://client.example/logout"],
            Contacts = ["ops@example.test"]
        }, cancellationToken);
        post.StatusCode.Should().Be(HttpStatusCode.Created);
        using var registration = JsonDocument.Parse(await post.Content.ReadAsStringAsync(cancellationToken));
        var clientId = registration.RootElement.GetProperty("client_id").GetString()!;
        var registrationUri = registration.RootElement.GetProperty("registration_client_uri").GetString()!;
        var token = registration.RootElement.GetProperty("registration_access_token").GetString()!;
        var tokenHash = Convert.ToBase64String(SHA256.HashData(WebEncoders.Base64UrlDecode(token)));
        registrationUri.Should().Be($"https://localhost/connect/register/{clientId}");

        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var get = await http.GetAsync(registrationUri, cancellationToken);
        get.StatusCode.Should().Be(HttpStatusCode.OK);
        using var clientInfo = JsonDocument.Parse(await get.Content.ReadAsStringAsync(cancellationToken));
        foreach (var property in new[]
                 {
                     "client_id", "client_name", "contacts", "grant_types", "post_logout_redirect_uris", "client_id_issued_at",
                     "client_secret_expires_at", "registration_access_token", "registration_client_uri"
                 })
        {
            JsonElement.DeepEquals(clientInfo.RootElement.GetProperty(property), registration.RootElement.GetProperty(property))
                .Should().BeTrue($"{property} should round-trip through EF");
        }

        clientInfo.RootElement.TryGetProperty("client_secret", out _).Should().BeFalse();

        await using var verificationScope = host.Services.CreateAsyncScope();
        var services = verificationScope.ServiceProvider;
        var tokenContext = services.GetRequiredService<DynamicClientManagementTokenDbContext>();
        var tokens = services.GetRequiredService<IDynamicClientManagementTokenStore>();
        var (_, secondToken) = services.GetRequiredService<IRegistrationAccessTokenFactory>().Create(clientId);
        await tokens.StoreAsync(secondToken, cancellationToken);

        if (failRevocation)
        {
            await tokenContext.Database.ExecuteSqlRawAsync("""
                CREATE TRIGGER BlockRevocation BEFORE UPDATE OF RevokedAtUtcTicks ON DynamicClientManagementTokens
                BEGIN SELECT RAISE(ABORT, 'token store temporarily unavailable'); END;
                """, cancellationToken);
        }

        using var delete = await http.DeleteAsync(registrationUri, cancellationToken);
        delete.StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await delete.Content.ReadAsStringAsync(cancellationToken)).Should().BeEmpty();

        using var afterDeletion = await http.GetAsync(registrationUri, cancellationToken);
        afterDeletion.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        afterDeletion.Headers.WwwAuthenticate.Single().ToString().Should().Be("Bearer error=\"invalid_token\"");
        var clients = services.GetRequiredService<IClientStore>();
        (await clients.FindClientByIdAsync(clientId)).Should().BeNull();

        (await tokens.FindAsync(clientId, secondToken.TokenHash, cancellationToken))!.RevokedAt.HasValue.Should().Be(!failRevocation);
        var revoked = await tokens.FindAsync(clientId, tokenHash, cancellationToken);
        revoked.Should().NotBeNull();
        revoked!.RevokedAt.HasValue.Should().Be(!failRevocation);
    }
}
