// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.Models;

namespace Open.IdentityServer.DynamicClientManagement.IntegrationTests;

public class RegisterEndpointGetTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly HttpClient _client;
    private readonly WebApplicationFactory<Program> _factory;

    public RegisterEndpointGetTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory;
        _client = CreateHttpsClient(factory);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Get_over_http_rejects_a_valid_registration_token(bool sendForwardedProto)
    {
        const string clientId = "insecure-get-client";
        var cancellationToken = TestContext.Current.CancellationToken;
        var tokenBytes = RandomNumberGenerator.GetBytes(32);
        var token = WebEncoders.Base64UrlEncode(tokenBytes);
        using var factory = _factory.WithWebHostBuilder(_ => { });
        using var scope = factory.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<IDynamicClientManagementStore>()
            .RegisterClientAsync(new Client { ClientId = clientId }, cancellationToken);
        await scope.ServiceProvider.GetRequiredService<IDynamicClientManagementTokenStore>()
            .StoreAsync(new DynamicClientManagementToken
            {
                ClientId = clientId, TokenHash = Convert.ToBase64String(SHA256.HashData(tokenBytes))
            }, cancellationToken);
        var path = $"/connect/register/{clientId}";
        using var https = CreateHttpsClient(factory);
        https.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var accepted = await https.GetAsync(path, cancellationToken);
        accepted.StatusCode.Should().Be(HttpStatusCode.OK);

        using var http = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (sendForwardedProto)
        {
            request.Headers.Add("X-Forwarded-Proto", "https");
        }

        using var rejected = await http.SendAsync(request, cancellationToken);

        rejected.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        rejected.Headers.CacheControl!.NoStore.Should().BeTrue();
        using var error = JsonDocument.Parse(await rejected.Content.ReadAsStringAsync(cancellationToken));
        error.RootElement.GetProperty("error").GetString().Should().Be("invalid_request");
        error.RootElement.TryGetProperty("registration_access_token", out _).Should().BeFalse();
    }

    [Fact]
    public async Task Get_without_bearer_token_returns_a_bare_challenge()
    {
        var response = await _client.GetAsync(
            "/connect/register/client-id",
            TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.Single().ToString().Should().Be("Bearer");
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).Should().BeEmpty();
    }

    [Fact]
    public async Task Get_accepts_token_only_after_its_hash_is_in_the_store()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        const string clientId = "protected-get-client";
        var tokenBytes = RandomNumberGenerator.GetBytes(32);
        var tokenHash = Convert.ToBase64String(SHA256.HashData(tokenBytes));
        using var factory = _factory.WithWebHostBuilder(_ => { });
        using var scope = factory.Services.CreateScope();
        var client = new Client { ClientId = clientId, ClientName = "Protected client" };
        var properties = new ClientPropertyAccessor(client);
        properties.Contacts = ["admin@client.test"];
        properties.SetAdditionalMetadata("custom_metadata", """{"enabled":true}""");
        client.Properties["__dcm_property:dcm_token_hash"] = tokenHash;
        await scope.ServiceProvider.GetRequiredService<IDynamicClientManagementStore>()
            .RegisterClientAsync(client, cancellationToken);
        using var httpClient = CreateHttpsClient(factory);
        httpClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", WebEncoders.Base64UrlEncode(tokenBytes));

        using var rejected = await httpClient.GetAsync($"/connect/register/{clientId}", cancellationToken);
        rejected.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        rejected.Headers.WwwAuthenticate.Single().ToString().Should().Be("Bearer error=\"invalid_token\"");
        using var error = JsonDocument.Parse(await rejected.Content.ReadAsStringAsync(cancellationToken));
        error.RootElement.GetProperty("error").GetString().Should().Be("invalid_token");
        error.RootElement.TryGetProperty("registration_access_token", out _).Should().BeFalse();

        await scope.ServiceProvider.GetRequiredService<IDynamicClientManagementTokenStore>()
            .StoreAsync(new DynamicClientManagementToken { ClientId = clientId, TokenHash = tokenHash }, cancellationToken);

        using var accepted = await httpClient.GetAsync($"/connect/register/{clientId}?example=value", cancellationToken);
        accepted.StatusCode.Should().Be(HttpStatusCode.OK);
        accepted.Headers.CacheControl!.NoStore.Should().BeTrue();
        using var response = JsonDocument.Parse(await accepted.Content.ReadAsStringAsync(cancellationToken));
        response.RootElement.GetProperty("client_id").GetString().Should().Be(clientId);
        response.RootElement.GetProperty("registration_access_token").GetString()
            .Should().Be(WebEncoders.Base64UrlEncode(tokenBytes));
        response.RootElement.GetProperty("registration_client_uri").GetString()
            .Should().Be(new Uri(httpClient.BaseAddress!, $"/connect/register/{clientId}").AbsoluteUri);
        response.RootElement.TryGetProperty("client_id_issued_at", out _).Should().BeFalse();
        response.RootElement.GetProperty("client_name").GetString().Should().Be(client.ClientName);
        response.RootElement.TryGetProperty("metadata", out _).Should().BeFalse();
        response.RootElement.TryGetProperty("client_secret", out _).Should().BeFalse();
        response.RootElement.TryGetProperty("client_secret_expires_at", out _).Should().BeFalse();
        response.RootElement.GetProperty("contacts")[0].GetString().Should().Be("admin@client.test");
        response.RootElement.GetProperty("custom_metadata").GetProperty("enabled").GetBoolean().Should().BeTrue();
        response.RootElement.TryGetProperty("dcm_token_hash", out _).Should().BeFalse();
    }

    [Fact]
    public async Task Get_with_a_token_for_a_missing_client_revokes_the_token_and_returns_401()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        const string clientId = "missing-client";
        var tokenBytes = RandomNumberGenerator.GetBytes(32);
        var tokenHash = Convert.ToBase64String(SHA256.HashData(tokenBytes));
        using var factory = _factory.WithWebHostBuilder(_ => { });
        using var scope = factory.Services.CreateScope();
        var tokenStore = scope.ServiceProvider.GetRequiredService<IDynamicClientManagementTokenStore>();
        await tokenStore.StoreAsync(new DynamicClientManagementToken { ClientId = clientId, TokenHash = tokenHash },
            cancellationToken);
        using var httpClient = CreateHttpsClient(factory);
        httpClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", WebEncoders.Base64UrlEncode(tokenBytes));

        using var response = await httpClient.GetAsync($"/connect/register/{clientId}", cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.Single().ToString().Should().Be("Bearer error=\"invalid_token\"");
        var token = await tokenStore.FindAsync(clientId, tokenHash, cancellationToken);
        token.Should().NotBeNull();
        token!.RevokedAt.Should().NotBeNull();
    }

    private static HttpClient CreateHttpsClient(WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
}
