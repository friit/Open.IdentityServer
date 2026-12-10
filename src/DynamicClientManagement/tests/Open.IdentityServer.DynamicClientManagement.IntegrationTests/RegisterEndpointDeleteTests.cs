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
using Microsoft.Extensions.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.DynamicClientManagement.Stores.Default;
using Open.IdentityServer.Models;
using Open.IdentityServer.Stores;

namespace Open.IdentityServer.DynamicClientManagement.IntegrationTests;

public class RegisterEndpointDeleteTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    private const string RegistrationPath = "/connect/register";
    private const string InvalidTokenChallenge = "Bearer error=\"invalid_token\"";

    [Fact]
    public async Task Delete_is_disabled_by_default()
    {
        using var client = CreateClient(factory);
        var registration = await RegisterAsync(client);

        using var response = await SendAsync(client, HttpMethod.Delete, registration.Uri, registration.Token);

        response.StatusCode.Should().Be(HttpStatusCode.MethodNotAllowed);
        response.Content.Headers.Allow.Should().Contain("GET");
    }

    [Fact]
    public async Task Delete_requires_https()
    {
        using var host = CreateDeletionHost();
        using var client = CreateClient(host, "http://localhost");

        using var response = await SendAsync(client, HttpMethod.Delete, RegistrationPath + "/client", null);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var error = await ReadJsonAsync(response);
        error.RootElement.GetProperty("error").GetString().Should().Be("invalid_request");
    }

    [Fact]
    public async Task Delete_returns_405_when_the_token_store_does_not_support_client_wide_revocation()
    {
        using var host = CreateDeletionHost(services =>
            services.AddSingleton<IDynamicClientManagementTokenStore, RegistrationOnlyTokenStore>());
        using var client = CreateClient(host);

        using var response = await SendAsync(client, HttpMethod.Delete, RegistrationPath + "/client", null);

        response.StatusCode.Should().Be(HttpStatusCode.MethodNotAllowed);
        response.Content.Headers.Allow.Should().Contain("GET");
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("invalid")]
    [InlineData("expired")]
    [InlineData("revoked")]
    [InlineData("other-client")]
    public async Task Delete_rejects_unusable_bearer_tokens(string scenario)
    {
        using var host = CreateDeletionHost();
        using var client = CreateClient(host);
        var registration = await RegisterAsync(client);
        var token = NewToken();
        var tokens = host.Services.GetRequiredService<IDynamicClientManagementTokenStore>();
        if (scenario is "expired" or "revoked" or "other-client")
        {
            await tokens.StoreAsync(new DynamicClientManagementToken
            {
                ClientId = scenario == "other-client" ? "some-other-client" : registration.Id,
                TokenHash = Hash(token),
                ExpiresAt = scenario == "expired" ? DateTimeOffset.UtcNow.AddHours(-1) : null,
                RevokedAt = scenario == "revoked" ? DateTimeOffset.UtcNow : null
            }, TestContext.Current.CancellationToken);
        }

        using var response = await SendAsync(client, HttpMethod.Delete, registration.Uri,
            scenario == "missing" ? null : token);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.Single().ToString().Should()
            .Be(scenario == "missing" ? "Bearer" : InvalidTokenChallenge);
        var clients = host.Services.GetRequiredService<IDynamicClientManagementStore>();
        (await clients.FindClientByIdAsync(registration.Id)).Should().NotBeNull();
    }

    [Fact]
    public async Task Delete_revokes_an_orphan_token_and_returns_401()
    {
        using var host = CreateDeletionHost();
        using var client = CreateClient(host);
        const string clientId = "missing-client";
        var token = NewToken();
        var cancellationToken = TestContext.Current.CancellationToken;
        var tokens = host.Services.GetRequiredService<IDynamicClientManagementTokenStore>();
        await tokens.StoreAsync(new DynamicClientManagementToken { ClientId = clientId, TokenHash = Hash(token) }, cancellationToken);

        using var response = await SendAsync(client, HttpMethod.Delete, $"{RegistrationPath}/{clientId}", token);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.Single().ToString().Should().Be(InvalidTokenChallenge);
        (await tokens.FindAsync(clientId, Hash(token), cancellationToken))!.RevokedAt.Should().NotBeNull();
    }

    [Fact]
    public async Task Delete_removes_the_client_revokes_its_tokens_and_removes_its_grants()
    {
        var grants = new TestGrantStore();
        using var host = CreateDeletionHost(services => services.AddSingleton<IPersistedGrantStore>(grants));
        using var client = CreateClient(host);
        var registration = await RegisterAsync(client);
        var other = await RegisterAsync(client);
        var secondToken = NewToken();
        var cancellationToken = TestContext.Current.CancellationToken;
        var tokens = host.Services.GetRequiredService<IDynamicClientManagementTokenStore>();
        await tokens.StoreAsync(new DynamicClientManagementToken
        {
            ClientId = registration.Id, TokenHash = Hash(secondToken)
        }, cancellationToken);
        await grants.StoreAsync(new PersistedGrant { Key = "refresh", ClientId = registration.Id, Type = "refresh_token" });
        await grants.StoreAsync(new PersistedGrant { Key = "reference", ClientId = registration.Id, Type = "reference_token" });
        await grants.StoreAsync(new PersistedGrant { Key = "other", ClientId = other.Id, Type = "refresh_token" });

        using var response = await SendAsync(client, HttpMethod.Delete, registration.Uri, registration.Token);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await response.Content.ReadAsStringAsync(cancellationToken)).Should().BeEmpty();
        using var scope = host.Services.CreateScope();
        var clients = scope.ServiceProvider.GetRequiredService<IClientStore>();
        (await clients.FindClientByIdAsync(registration.Id)).Should().BeNull();
        (await clients.FindClientByIdAsync(other.Id)).Should().NotBeNull();
        (await tokens.FindAsync(registration.Id, Hash(registration.Token), cancellationToken))!.RevokedAt.Should().NotBeNull();
        (await tokens.FindAsync(registration.Id, Hash(secondToken), cancellationToken))!.RevokedAt.Should().NotBeNull();
        (await tokens.FindAsync(other.Id, Hash(other.Token), cancellationToken))!.RevokedAt.Should().BeNull();
        (await grants.GetAllAsync(new PersistedGrantFilter { ClientId = registration.Id })).Should().BeEmpty();
        (await grants.GetAsync("other")).Should().NotBeNull();

        using var get = await SendAsync(client, HttpMethod.Get, registration.Uri, registration.Token);
        using var deleteAgain = await SendAsync(client, HttpMethod.Delete, registration.Uri, registration.Token);
        get.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        deleteAgain.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Concurrent_deletes_only_return_204_once()
    {
        using var host = CreateDeletionHost();
        using var client = CreateClient(host);
        var registration = await RegisterAsync(client);

        var requests = await Task.WhenAll(
            SendAsync(client, HttpMethod.Delete, registration.Uri, registration.Token),
            SendAsync(client, HttpMethod.Delete, registration.Uri, registration.Token));
        using var first = requests[0];
        using var second = requests[1];

        new[] { first.StatusCode, second.StatusCode }.Should()
            .BeEquivalentTo(new[] { HttpStatusCode.NoContent, HttpStatusCode.Unauthorized });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Delete_only_runs_grant_cleanup_after_the_client_is_removed(bool failClientDeletion)
    {
        var grants = new TestGrantStore { FailRemoval = true };
        using var host = CreateDeletionHost(services =>
        {
            services.AddSingleton<IPersistedGrantStore>(grants);
            if (failClientDeletion)
            {
                services.AddSingleton<IDynamicClientManagementStore, FailingDeletionStore>();
            }
        });
        using var client = CreateClient(host);
        var registration = await RegisterAsync(client);

        using var response = await SendAsync(client, HttpMethod.Delete, registration.Uri, registration.Token);

        response.StatusCode.Should().Be(failClientDeletion ? HttpStatusCode.InternalServerError : HttpStatusCode.NoContent);
        var clients = host.Services.GetRequiredService<IDynamicClientManagementStore>();
        (await clients.FindClientByIdAsync(registration.Id) is not null).Should().Be(failClientDeletion);
        var tokens = host.Services.GetRequiredService<IDynamicClientManagementTokenStore>();
        var token = await tokens.FindAsync(registration.Id, Hash(registration.Token), TestContext.Current.CancellationToken);
        token!.RevokedAt.HasValue.Should().Be(!failClientDeletion);
        grants.RemovalAttempts.Should().Be(failClientDeletion ? 0 : 1);
    }

    [Fact]
    public async Task Delete_still_removes_grants_when_token_revocation_fails()
    {
        var grants = new TestGrantStore();
        using var host = CreateDeletionHost(services =>
        {
            services.AddSingleton<IPersistedGrantStore>(grants);
            services.AddSingleton<IDynamicClientManagementTokenStore, FailingTokenRevocationStore>();
        });
        using var client = CreateClient(host);
        var registration = await RegisterAsync(client);
        await grants.StoreAsync(new PersistedGrant { Key = "refresh", ClientId = registration.Id, Type = "refresh_token" });

        using var response = await SendAsync(client, HttpMethod.Delete, registration.Uri, registration.Token);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await grants.GetAsync("refresh")).Should().BeNull();
        using var get = await SendAsync(client, HttpMethod.Get, registration.Uri, registration.Token);
        get.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    private WebApplicationFactory<Program> CreateDeletionHost(Action<IServiceCollection>? configure = null) =>
        factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
        {
            services.PostConfigure<DynamicClientManagementOptions>(options => options.EnableClientDeletion = true);
            configure?.Invoke(services);
        }));

    private static HttpClient CreateClient(WebApplicationFactory<Program> host, string address = "https://localhost") =>
        host.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri(address), AllowAutoRedirect = false });

    private static async Task<(string Id, string Uri, string Token)> RegisterAsync(HttpClient client)
    {
        using var response = await client.PostAsJsonAsync(RegistrationPath, new RegisterRequestDTO
        {
            GrantTypes = ["client_credentials"]
        }, TestContext.Current.CancellationToken);
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        using var responseJson = await ReadJsonAsync(response);
        var body = responseJson.RootElement;
        return (body.GetProperty("client_id").GetString()!, body.GetProperty("registration_client_uri").GetString()!,
            body.GetProperty("registration_access_token").GetString()!);
    }

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string uri, string? token)
    {
        using var request = new HttpRequestMessage(method, uri);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response) =>
        JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

    private static string NewToken() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

    private static string Hash(string token) => Convert.ToBase64String(SHA256.HashData(WebEncoders.Base64UrlDecode(token)));

    private sealed class FailingDeletionStore(ICollection<Client> clients)
        : InMemoryDynamicClientManagementStore(clients), IDynamicClientManagementStore
    {
        Task<bool> IDynamicClientManagementStore.DeleteClientAsync(string clientId, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Deletion failed");
    }

    private class RegistrationOnlyTokenStore : IDynamicClientManagementTokenStore
    {
        private readonly InMemoryDynamicClientManagementTokenStore _store = new();

        public Task StoreAsync(DynamicClientManagementToken token, CancellationToken cancellationToken = default) =>
            _store.StoreAsync(token, cancellationToken);

        public Task<DynamicClientManagementToken?> FindAsync(string clientId, string tokenHash, CancellationToken cancellationToken = default) =>
            _store.FindAsync(clientId, tokenHash, cancellationToken);

        public Task<bool> ReplaceAsync(string clientId, string currentTokenHash, DynamicClientManagementToken replacement,
            CancellationToken cancellationToken = default) => _store.ReplaceAsync(clientId, currentTokenHash, replacement, cancellationToken);

        public Task<bool> RevokeAsync(string clientId, string tokenHash, CancellationToken cancellationToken = default) =>
            _store.RevokeAsync(clientId, tokenHash, cancellationToken);
    }

    private sealed class FailingTokenRevocationStore : RegistrationOnlyTokenStore, IDynamicClientManagementTokenRevocationStore
    {
        public Task RevokeAllAsync(string clientId, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Token revocation failed");
    }

    private sealed class TestGrantStore : IPersistedGrantStore
    {
        private readonly Dictionary<string, PersistedGrant> _grants = new();
        public bool FailRemoval { get; init; }
        public int RemovalAttempts { get; private set; }

        public Task StoreAsync(PersistedGrant grant)
        {
            _grants.Add(grant.Key, grant);
            return Task.CompletedTask;
        }

        public Task<PersistedGrant> GetAsync(string key) => Task.FromResult(_grants.GetValueOrDefault(key)!);

        public Task<IEnumerable<PersistedGrant>> GetAllAsync(PersistedGrantFilter filter) =>
            Task.FromResult(_grants.Values.Where(grant => filter.ClientIds.Contains(grant.ClientId)));

        public Task RemoveAsync(string key)
        {
            _grants.Remove(key);
            return Task.CompletedTask;
        }

        public async Task RemoveAllAsync(PersistedGrantFilter filter)
        {
            RemovalAttempts++;
            if (FailRemoval)
            {
                throw new InvalidOperationException("Grant cleanup failed");
            }

            foreach (var grant in (await GetAllAsync(filter)).ToArray())
            {
                await RemoveAsync(grant.Key);
            }
        }
    }
}
