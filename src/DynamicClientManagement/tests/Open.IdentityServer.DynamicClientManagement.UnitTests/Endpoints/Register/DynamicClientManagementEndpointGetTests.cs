// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Parser.Models;
using Open.IdentityServer.DynamicClientManagement.Services;
using Open.IdentityServer.DynamicClientManagement.Services.Default;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.Models;
using Open.IdentityServer.Storage.Services;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Endpoints.Register;

public class DynamicClientManagementEndpointGetTests : DynamicClientManagementEndpointTestBase
{
    private const string RotationClientId = "rotation-client";
    private const string CurrentToken = "AQIDBA";
    private const string ReplacementToken = "BQYHCA";
    private static readonly string CurrentTokenHash = Convert.ToBase64String(SHA256.HashData(new byte[] { 1, 2, 3, 4 }));

    private readonly IDynamicClientManagementStore _clientStore = Mock.Of<IDynamicClientManagementStore>();
    private readonly IDynamicClientManagementTokenStore _tokenStore = Mock.Of<IDynamicClientManagementTokenStore>();
    private readonly IDynamicClientManagementTokenFactory _tokenFactory = Mock.Of<IDynamicClientManagementTokenFactory>();
    private readonly DynamicClientManagementOptions _options = new();

    public DynamicClientManagementEndpointGetTests() : base(HttpMethods.Get)
    {
        Service = new DynamicClientManagementService(
            _clientStore,
            _tokenStore,
            new DefaultClientMetadataMapper(),
            Mock.Of<IHttpContextAccessor>(),
            Options.Create(_options),
            NullLogger<DynamicClientManagementService>.Instance,
            Validator,
            ResponseGenerator,
            _tokenFactory);
    }

    [Fact]
    public async Task process_when_GET_and_invalid_token_expect_401()
    {
        const string token = "invalid_token";
        Context.Request.Headers.Authorization = "Bearer " + token;
        SetupGetRequest("client_id", token);

        Mock.Get(Validator)
            .Setup(x => x.ValidateTokenAsync("client_id", token, Context.RequestAborted))
            .ReturnsAsync(false);

        await Endpoint.ProcessGetAsync(Context, "client_id");

        Context.Response.StatusCode.Should().Be(401);
        Context.Response.Headers.WWWAuthenticate.ToString().Should().Be("Bearer error=\"invalid_token\"");
        Mock.Get(_clientStore).Verify(store => store.FindClientByIdAsync(It.IsAny<string>()), Times.Never);
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);

        response.GetProperty("error")
            .GetString()
            .Should()
            .Be("invalid_token");
    }

    [Fact]
    public async Task process_when_GET_and_empty_client_id_expect_400()
    {
        await Endpoint.ProcessGetAsync(Context, "");

        Context.Response.StatusCode.Should().Be(400);
    }

    [Fact]
    public async Task process_when_GET_and_no_token_expect_401_with_bare_challenge()
    {
        SetupGetRequest("client_id", null);

        await Endpoint.ProcessGetAsync(Context, "client_id");

        Context.Response.StatusCode.Should().Be(401);
        Context.Response.Headers.WWWAuthenticate.ToString().Should().Be("Bearer");
        Context.Response.Headers.CacheControl.ToString().Should().Be("no-store");
        Context.Response.Body.Length.Should().Be(0);
    }

    [Fact]
    public async Task process_when_GET_and_client_not_found_expect_401()
    {
        Mock.Get(_clientStore)
            .Setup(x => x.FindClientByIdAsync("client_id"))
            .ReturnsAsync((Client?)null);

        const string token = "AQIDBA";
        Context.Request.Headers.Authorization = "Bearer " + token;
        SetupGetRequest("client_id", token);
        Mock.Get(Validator)
            .Setup(x => x.ValidateTokenAsync("client_id", token, Context.RequestAborted))
            .ReturnsAsync(true);

        await Endpoint.ProcessGetAsync(Context, "client_id");

        Context.Response.StatusCode.Should().Be(401);
        Mock.Get(_tokenStore).Verify(
            store => store.RevokeAsync("client_id", CurrentTokenHash, Context.RequestAborted), Times.Once);
        Context.Response.Headers.WWWAuthenticate.ToString().Should().Be("Bearer error=\"invalid_token\"");
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);

        response.GetProperty("error")
            .GetString()
            .Should()
            .Be("invalid_token");
    }

    [Fact]
    public async Task process_when_GET_and_validation_throws_exception_should_propagate_exception()
    {
        const string token = "token";
        SetupGetRequest("client_id", token);
        Context.Request.Headers.Authorization = "Bearer " + token;

        var client = new Client
        {
            ClientId = "client_id"
        };

        Mock.Get(_clientStore)
            .Setup(x => x.FindClientByIdAsync("client_id"))
            .ReturnsAsync(client);

        Mock.Get(Validator)
            .Setup(x => x.ValidateTokenAsync("client_id", token, Context.RequestAborted))
            .ThrowsAsync(new Exception());

        var act = async () => await Endpoint.ProcessGetAsync(Context, "client_id");

        await act.Should().ThrowAsync<Exception>();
    }

    [Fact]
    public async Task process_when_GET_is_authorized_expect_client()
    {
        const string token = "valid_token";
        Context.Request.Scheme = "https";
        Context.Request.Host = new HostString("server.example", 8443);
        Context.Request.PathBase = "/identity";
        Context.Request.Path = "/connect/register/client_id";
        SetupGetRequest("client_id", token);

        var client = new Client
        {
            ClientId = "client_id",
            ClientName = "client_name"
        };

        Mock.Get(_clientStore)
            .Setup(x => x.FindClientByIdAsync("client_id"))
            .ReturnsAsync(client);

        Mock.Get(Validator)
            .Setup(x => x.ValidateTokenAsync("client_id", token, Context.RequestAborted))
            .ReturnsAsync(true);

        var clientResponse = new ClientReadResponseDTO
        {
            ClientId = "client_id",
            ClientSecret = "registration-only",
            ClientName = "client_name",
            AdditionalMetadata = new()
            {
                ["CLIENT_SECRET"] = JsonSerializer.SerializeToElement("registration-only"),
                ["custom_metadata"] = JsonSerializer.SerializeToElement("custom-value")
            }
        };

        Mock.Get(ResponseGenerator)
            .Setup(x => x.GenerateGetResponseAsync(client, Context.RequestAborted))
            .ReturnsAsync(clientResponse);

        await Endpoint.ProcessGetAsync(Context, "client_id");

        Context.Response.StatusCode.Should().Be(200);
        Mock.Get(Validator).Verify(
            x => x.ValidateTokenAsync("client_id", token, Context.RequestAborted),
            Times.Once());
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);
        response.TryGetProperty("client_secret", out _).Should().BeFalse();
        response.TryGetProperty("CLIENT_SECRET", out _).Should().BeFalse();
        response.GetProperty("custom_metadata").GetString().Should().Be("custom-value");
        response.GetProperty("registration_access_token").GetString().Should().Be(token);
        response.GetProperty("registration_client_uri").GetString()
            .Should().Be("https://server.example:8443/identity/connect/register/client_id");

        response.GetProperty("client_id")
            .GetString()
            .Should()
            .Be("client_id");

        response.GetProperty("client_name")
            .GetString()
            .Should()
            .Be("client_name");
    }

    [Fact]
    public async Task process_when_GET_token_is_old_enough_should_return_the_replacement()
    {
        SetupReadWithStoredToken(age: TimeSpan.FromDays(2));
        var replacement = SetupTokenReplacement(replaced: true);

        await Endpoint.ProcessGetAsync(Context, RotationClientId);

        Context.Response.StatusCode.Should().Be(StatusCodes.Status200OK);
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);
        response.GetProperty("registration_access_token").GetString().Should().Be(ReplacementToken);
        Mock.Get(_tokenStore).Verify(
            store => store.ReplaceAsync(RotationClientId, CurrentTokenHash, replacement, Context.RequestAborted), Times.Once);
    }

    [Theory]
    [InlineData(false, 2)]
    [InlineData(true, 0)]
    public async Task process_when_GET_should_not_rotate_returns_the_current_token(bool enableRotation, int tokenAgeInDays)
    {
        SetupReadWithStoredToken(age: TimeSpan.FromDays(tokenAgeInDays), enableRotation: enableRotation);

        await Endpoint.ProcessGetAsync(Context, RotationClientId);

        Context.Response.StatusCode.Should().Be(StatusCodes.Status200OK);
        var response = await ReadResponseJsonAsync(Context);
        response.GetProperty("registration_access_token").GetString().Should().Be(CurrentToken);
        Mock.Get(_tokenFactory).VerifyNoOtherCalls();
        Mock.Get(_tokenStore).Verify(
            store => store.ReplaceAsync(RotationClientId, CurrentTokenHash, It.IsAny<DynamicClientManagementToken>(),
                Context.RequestAborted), Times.Never);
    }

    [Fact]
    public async Task process_when_GET_token_has_expired_should_return_401_without_rotating()
    {
        SetupReadWithStoredToken(age: TimeSpan.FromDays(2), expiresAt: DateTimeOffset.UtcNow.AddHours(-1));

        await Endpoint.ProcessGetAsync(Context, RotationClientId);

        await ExpectInvalidRotationTokenAsync();
        Mock.Get(_tokenFactory).VerifyNoOtherCalls();
        Mock.Get(_tokenStore).Verify(
            store => store.ReplaceAsync(RotationClientId, CurrentTokenHash, It.IsAny<DynamicClientManagementToken>(),
                Context.RequestAborted), Times.Never);
    }

    [Fact]
    public async Task process_when_GET_token_replacement_returns_false_should_return_401()
    {
        SetupReadWithStoredToken(age: TimeSpan.FromDays(2));
        var replacement = SetupTokenReplacement(replaced: false);

        await Endpoint.ProcessGetAsync(Context, RotationClientId);

        await ExpectInvalidRotationTokenAsync();
        Mock.Get(_tokenStore).Verify(
            store => store.ReplaceAsync(RotationClientId, CurrentTokenHash, replacement, Context.RequestAborted), Times.Once);
    }

    private void SetupReadWithStoredToken(TimeSpan age, bool enableRotation = true, DateTimeOffset? expiresAt = null)
    {
        _options.RegistrationAccessTokenRotation.EnableRotation = enableRotation;
        _options.RegistrationAccessTokenRotation.RotateAfter = TimeSpan.FromDays(1);
        SetupGetRequest(RotationClientId, CurrentToken);
        Mock.Get(Validator)
            .Setup(validator => validator.ValidateTokenAsync(RotationClientId, CurrentToken, Context.RequestAborted))
            .ReturnsAsync(true);
        var client = new Client { ClientId = RotationClientId };
        Mock.Get(_clientStore).Setup(store => store.FindClientByIdAsync(RotationClientId)).ReturnsAsync(client);
        Mock.Get(ResponseGenerator)
            .Setup(generator => generator.GenerateGetResponseAsync(client, Context.RequestAborted))
            .ReturnsAsync(new ClientReadResponseDTO { ClientId = RotationClientId });
        Mock.Get(_tokenStore)
            .Setup(store => store.FindAsync(RotationClientId, CurrentTokenHash, Context.RequestAborted))
            .ReturnsAsync(new DynamicClientManagementToken
            {
                ClientId = RotationClientId,
                TokenHash = CurrentTokenHash,
                CreatedAt = DateTimeOffset.UtcNow - age,
                ExpiresAt = expiresAt
            });
    }

    private DynamicClientManagementToken SetupTokenReplacement(bool replaced)
    {
        var replacement = new DynamicClientManagementToken
        {
            ClientId = RotationClientId,
            TokenHash = Convert.ToBase64String(SHA256.HashData(new byte[] { 5, 6, 7, 8 }))
        };
        Mock.Get(_tokenFactory).Setup(factory => factory.Create(RotationClientId))
            .Returns(new DynamicClientManagementTokenCreationResult(ReplacementToken, replacement));
        Mock.Get(_tokenStore)
            .Setup(store => store.ReplaceAsync(RotationClientId, CurrentTokenHash, replacement, Context.RequestAborted))
            .ReturnsAsync(replaced);
        return replacement;
    }

    private async Task ExpectInvalidRotationTokenAsync()
    {
        Context.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        Context.Response.Headers.WWWAuthenticate.ToString().Should().Be("Bearer error=\"invalid_token\"");
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);
        response.GetProperty("error").GetString().Should().Be("invalid_token");
        response.TryGetProperty("registration_access_token", out _).Should().BeFalse();
    }

    private void SetupGetRequest(string clientId, string? token)
    {
        Mock.Get(Parser)
            .Setup(x => x.ParseGetRequestAsync(Context, clientId, Context.RequestAborted))
            .ReturnsAsync(new GetRequestParseResult
            {
                ClientId = clientId,
                DCMToken = token
            });
    }
}
