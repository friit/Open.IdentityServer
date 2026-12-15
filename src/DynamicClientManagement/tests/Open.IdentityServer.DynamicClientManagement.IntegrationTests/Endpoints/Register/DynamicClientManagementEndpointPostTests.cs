// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using AwesomeAssertions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Services;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.Models;

namespace Open.IdentityServer.DynamicClientManagement.IntegrationTests;

public class DynamicClientManagementEndpointPostTests(WebApplicationFactory<Program> factory) : DynamicClientManagementEndpointIntegrationTestBase(factory)
{
    private readonly HttpClient _client = CreateClient(factory);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DynamicClientManagementEndpoint_WhenPOSTOverHttp_ShouldRejectRegistration(bool sendForwardedProto)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        using var request = new HttpRequestMessage(HttpMethod.Post, "http://localhost/connect/register")
        {
            Content = JsonContent.Create(new RegisterRequestDTO
            {
                RedirectUris = ["https://client.test/callback"],
                GrantTypes = ["authorization_code"]
            })
        };
        if (sendForwardedProto)
        {
            request.Headers.Add("X-Forwarded-Proto", "https");
        }

        using var response = await client.SendAsync(request, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var error = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        error.RootElement.GetProperty("error").GetString().Should().Be("invalid_request");
        error.RootElement.TryGetProperty("registration_access_token", out _).Should().BeFalse();
    }
    
    [Fact]
    public async Task DynamicClientManagementEndpoint_WhenPOST_ShouldReturn201ClientMetadataAndRegistrationAccessToken()
    {
        var registerRequest = new RegisterRequestDTO
        {
            RedirectUris = ["https://redirect-uri.test/callback", "https://redirect-uri2.test/callback"],
            PostLogoutRedirectUris = ["https://redirect-uri.test/signed-out"],
            TokenEndpointAuthMethod = "client_secret_post",
            GrantTypes = ["authorization_code"],
            ClientName = "client_name",
            ClientUri = "https://client.test",
            LogoUri = "https://client.test/logo.png",
            Scope = "scope1 scope2",
            Contacts = ["contact1", "contact2"],
            TermsOfServiceUri = "https://client.test/terms",
            PolicyUri = "https://client.test/policy",
            SoftwareId = "software_id",
            SoftwareVersion = "software_version",
            AdditionalMetadata = new Dictionary<string, JsonElement>
            {
                ["unknown_metadata"] = JsonSerializer.SerializeToElement("discard"),
                ["client_name#fr"] = JsonSerializer.SerializeToElement("Client français")
            }
        };
        
        var response = await _client.PostAsJsonAsync(
            "connect/register", 
            registerRequest, 
            TestContext.Current.CancellationToken);
        
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        
        var responseContent = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        responseContent.Should().NotBeNullOrEmpty();
        
        using var responseDocument = JsonDocument.Parse(responseContent);
        var responseJson = responseDocument.RootElement;
        
        var clientId = responseJson.GetProperty("client_id").GetString();
        clientId.Should().NotBeNullOrWhiteSpace();
        responseJson.GetProperty("client_secret").GetString().Should().NotBeNullOrWhiteSpace();
        var registrationAccessToken = responseJson.GetProperty("registration_access_token").GetString();
        registrationAccessToken.Should().NotBeNullOrWhiteSpace();
        var registrationClientUri = responseJson.GetProperty("registration_client_uri").GetString();
        registrationClientUri.Should().NotBeNullOrWhiteSpace();
        new Uri(registrationClientUri!).Should().Be(new Uri($"https://localhost/connect/register/{clientId}"));
        responseJson.GetProperty("client_id_issued_at").GetInt64().Should().BePositive();
        responseJson.GetProperty("client_secret_expires_at").GetInt64().Should().BeGreaterThanOrEqualTo(0);
        
        responseJson.TryGetProperty("unknown_metadata", out _).Should().BeFalse();
        registerRequest.AdditionalMetadata!.Remove("unknown_metadata");
        ShouldContainRequestedMetadata(responseJson, registerRequest);
        responseJson.TryGetProperty("jwks", out _).Should().BeFalse();
        responseJson.TryGetProperty("jwks_uri", out _).Should().BeFalse();
        responseJson.GetProperty("enabled").GetBoolean().Should().BeTrue();
        responseJson.TryGetProperty("software_statement", out _).Should().BeFalse();

        using var getRequest = new HttpRequestMessage(HttpMethod.Get, registrationClientUri);
        getRequest.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            registrationAccessToken);

        var getResponse = await _client.SendAsync(
            getRequest,
            TestContext.Current.CancellationToken);

        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using var getResponseDocument = JsonDocument.Parse(
            await getResponse.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var getResponseJson = getResponseDocument.RootElement;

        getResponseJson.GetProperty("client_id").GetString().Should().Be(clientId);
        getResponseJson.GetProperty("registration_access_token").GetString().Should().Be(registrationAccessToken);
        getResponseJson.GetProperty("registration_client_uri").GetString().Should().Be(registrationClientUri);
        getResponseJson.GetProperty("client_secret_expires_at").GetInt64().Should().Be(0);
        getResponseJson.TryGetProperty("client_secret", out _).Should().BeFalse();
        getResponseJson.GetProperty("client_id_issued_at").GetInt64()
            .Should().Be(responseJson.GetProperty("client_id_issued_at").GetInt64());
        getResponseJson.TryGetProperty("unknown_metadata", out _).Should().BeFalse();
        ShouldContainRequestedMetadata(getResponseJson, registerRequest);
    }

    [Theory]
    [InlineData("client_secret_basic")]
    [InlineData("client_secret_post")]
    public async Task Post_uses_the_configured_client_secret_generator(string tokenEndpointAuthMethod)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var generator = new TestClientSecretGenerator();
        using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<IDynamicClientManagementSecretGenerator>(generator)));
        using var client = CreateClient(host);

        using var response = await client.PostAsJsonAsync("connect/register", new RegisterRequestDTO
        {
            GrantTypes = ["client_credentials"],
            TokenEndpointAuthMethod = tokenEndpointAuthMethod
        }, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        var registration = await response.Content.ReadFromJsonAsync<ClientRegistrationResponseDTO>(cancellationToken);
        registration.Should().NotBeNull();
        registration!.ClientSecret.Should().Be(TestClientSecretGenerator.Secret);

        using var scope = host.Services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IDynamicClientManagementStore>();
        var storedClient = await store.FindClientByIdAsync(registration.ClientId);
        var expectedHash = Convert.ToBase64String(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(TestClientSecretGenerator.Secret)));
        storedClient.ClientSecrets.Should().ContainSingle().Which.Value.Should().Be(expectedHash);
    }

    private sealed class TestClientSecretGenerator : IDynamicClientManagementSecretGenerator
    {
        public const string Secret = "generated-in-the-test";

        public string GenerateSharedSecret() => Secret;
    }

    [Theory]
    [InlineData(null)]
    [InlineData(30)]
    public async Task Post_stores_registration_access_token_with_the_configured_lifetime(int? lifetimeInDays)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        TimeSpan? lifetime = lifetimeInDays is { } days ? TimeSpan.FromDays(days) : null;
        using var host = Factory.WithWebHostBuilder(builder =>
        {
            if (lifetime is { } configuredLifetime)
            {
                builder.ConfigureServices(services => services.PostConfigure<DynamicClientManagementOptions>(options =>
                    options.RegistrationAccessTokenRotation.Lifetime = configuredLifetime));
            }
        });
        using var client = CreateClient(host);

        using var response = await client.PostAsJsonAsync("connect/register", new RegisterRequestDTO
        {
            GrantTypes = ["client_credentials"]
        }, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        var registration = await response.Content.ReadFromJsonAsync<ClientRegistrationResponseDTO>(cancellationToken);
        registration.Should().NotBeNull();
        var bearerToken = registration!.RegistrationAccessToken;
        bearerToken.Should().NotBeNullOrWhiteSpace();
        var tokenHash = Convert.ToBase64String(SHA256.HashData(WebEncoders.Base64UrlDecode(bearerToken!)));

        using var scope = host.Services.CreateScope();
        var tokens = scope.ServiceProvider.GetRequiredService<IDynamicClientManagementTokenStore>();
        var storedToken = await tokens.FindAsync(registration.ClientId, tokenHash, cancellationToken);
        storedToken.Should().NotBeNull();
        storedToken!.ExpiresAt.Should().Be(lifetime is { } duration ? storedToken.CreatedAt.Add(duration) : null);
    }

    [Fact]
    public async Task DynamicClientManagementEndpoint_WhenPOSTWithSignedSoftwareStatement_ShouldReturn201ClientMetadataAndRegistrationAccessToken()
    {
        const string issuer = "https://issuer.test";

        using var signingRsa = RSA.Create(2048);
        var validationKey = new RsaSecurityKey(signingRsa.ExportParameters(false));
        var softwareStatement = CreateSignedSoftwareStatement(signingRsa, issuer);

        using var configuredFactory = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services =>
                services.PostConfigure<DynamicClientManagementOptions>(options =>
                {
                    options.RequireSoftwareStatement = true;
                    options.SoftwareStatementSignatureValidationOptions.IssuerSigningKeys[issuer] =
                        [validationKey];
                })));
        using var client = CreateClient(configuredFactory);

        var registerRequest = new RegisterRequestDTO
        {
            RedirectUris = ["https://signed-client.test/callback"],
            TokenEndpointAuthMethod = "client_secret_basic",
            GrantTypes = ["authorization_code"],
            ClientName = "unsigned-client-name",
            SoftwareStatement = softwareStatement
        };

        var response = await client.PostAsJsonAsync(
            "connect/register",
            registerRequest,
            TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        using var responseDocument = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var responseJson = responseDocument.RootElement;

        var clientId = responseJson.GetProperty("client_id").GetString();
        clientId.Should().NotBeNullOrWhiteSpace();
        var registrationAccessToken = responseJson.GetProperty("registration_access_token").GetString();
        registrationAccessToken.Should().NotBeNullOrWhiteSpace();
        var registrationClientUri = responseJson.GetProperty("registration_client_uri").GetString();
        registrationClientUri.Should().NotBeNullOrWhiteSpace();
        new Uri(registrationClientUri!).AbsolutePath.Should().Be($"/connect/register/{clientId}");
        responseJson.GetProperty("client_name").GetString().Should().Be("signed-client-name");
        responseJson.GetProperty("software_statement").GetString().Should().Be(softwareStatement);
        responseJson.TryGetProperty("unknown_statement_metadata", out _).Should().BeFalse();
        responseJson.GetProperty("redirect_uris")[0].GetString()
            .Should().Be("https://signed-client.test/callback");

        using var getRequest = new HttpRequestMessage(HttpMethod.Get, registrationClientUri);
        getRequest.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            registrationAccessToken);

        var getResponse = await client.SendAsync(
            getRequest,
            TestContext.Current.CancellationToken);

        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using var getResponseDocument = JsonDocument.Parse(
            await getResponse.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var getResponseJson = getResponseDocument.RootElement;

        getResponseJson.GetProperty("client_id").GetString().Should().Be(clientId);
        getResponseJson.GetProperty("client_name").GetString().Should().Be("signed-client-name");
        getResponseJson.GetProperty("redirect_uris")[0].GetString()
            .Should().Be("https://signed-client.test/callback");
    }

    [Fact]
    public async Task DynamicClientManagementEndpoint_WhenPOSTConfiguresAdditionalMetadata_ShouldReturnOnlyAllowedFields()
    {
        const string issuer = "https://issuer.test";
        const string bodyField = "deployment_metadata";
        const string statementField = "software_channel";
        const string nullField = "optional_metadata";
        var cancellationToken = TestContext.Current.CancellationToken;
        using var signingKey = RSA.Create(2048);
        var publicKey = new RsaSecurityKey(signingKey.ExportParameters(false));
        using var factory = Factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.PostConfigure<DynamicClientManagementOptions>(options =>
            {
                options.AllowedAdditionalMetadataFields.UnionWith([bodyField, statementField, nullField]);
                options.SoftwareStatementSignatureValidationOptions.IssuerSigningKeys[issuer] = [publicKey];
            })));
        using var client = CreateClient(factory);
        var deploymentMetadata = JsonSerializer.SerializeToElement(new { region = "eu", canary = true });
        var request = new RegisterRequestDTO
        {
            GrantTypes = ["authorization_code"],
            RedirectUris = ["https://client.test/callback"],
            SoftwareStatement = CreateSignedSoftwareStatement(signingKey, issuer, new Claim(statementField, "stable")),
            AdditionalMetadata = new Dictionary<string, JsonElement>
            {
                [bodyField] = deploymentMetadata,
                [statementField] = JsonSerializer.SerializeToElement("beta"),
                [nullField] = JsonSerializer.SerializeToElement<string?>(null),
                ["unknown_metadata"] = JsonSerializer.SerializeToElement("discard"),
                ["Deployment_Metadata"] = JsonSerializer.SerializeToElement("discard"),
                ["client_name#fr"] = JsonSerializer.SerializeToElement("Client français")
            }
        };

        using var response = await client.PostAsJsonAsync("connect/register", request, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        using var responseDocument = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var responseJson = responseDocument.RootElement;
        JsonElement.DeepEquals(responseJson.GetProperty(bodyField), deploymentMetadata).Should().BeTrue();
        responseJson.GetProperty(statementField).GetString().Should().Be("stable");
        responseJson.GetProperty("client_name#fr").GetString().Should().Be("Client français");
        responseJson.TryGetProperty(nullField, out _).Should().BeFalse();
        responseJson.TryGetProperty("unknown_metadata", out _).Should().BeFalse();
        responseJson.TryGetProperty("unknown_statement_metadata", out _).Should().BeFalse();
        responseJson.TryGetProperty("Deployment_Metadata", out _).Should().BeFalse();

        using var scope = factory.Services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IDynamicClientManagementStore>();
        var clientId = responseJson.GetProperty("client_id").GetString()!;
        var storedClient = await store.FindClientByIdAsync(clientId);
        storedClient.Should().NotBeNull();

        var storedMetadata = new ClientPropertyAccessor(storedClient!).GetAdditionalMetadata()
            .ToDictionary(property => property.Name, property => property.Value, StringComparer.Ordinal);
        storedMetadata.Keys.Should().BeEquivalentTo(new[] { bodyField, statementField, "client_name#fr" });
        using var storedDeployment = JsonDocument.Parse(storedMetadata[bodyField]);
        JsonElement.DeepEquals(storedDeployment.RootElement, deploymentMetadata).Should().BeTrue();
        JsonSerializer.Deserialize<string>(storedMetadata[statementField]).Should().Be("stable");
        JsonSerializer.Deserialize<string>(storedMetadata["client_name#fr"]).Should().Be("Client français");
    }

    [Fact]
    public async Task DynamicClientManagementEndpoint_WhenPOSTWithPublicJwk_ShouldReturnItAndOmitUnsetFields()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var rsa = RSA.Create(2048);
        var publicKey = rsa.ExportParameters(false);
        var request = new RegisterRequestDTO
        {
            RedirectUris = ["https://client.test/callback"],
            GrantTypes = ["authorization_code"],
            TokenEndpointAuthMethod = "private_key_jwt",

            JsonWebKeySet = JsonSerializer.SerializeToElement(new
            {
                keys = new[] { new { kty = "RSA", n = Base64UrlEncoder.Encode(publicKey.Modulus), e = Base64UrlEncoder.Encode(publicKey.Exponent) } }
            })
        };

        using var response = await _client.PostAsJsonAsync("connect/register", request, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        using var responseDocument = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var responseJson = responseDocument.RootElement;
        responseJson.TryGetProperty("pairwise_subject_salt", out _).Should().BeFalse();
        responseJson.TryGetProperty("jwks_uri", out _).Should().BeFalse();
        responseJson.TryGetProperty("client_secret", out _).Should().BeFalse();
        responseJson.TryGetProperty("client_secret_expires_at", out _).Should().BeFalse();
        responseJson.TryGetProperty("scope", out _).Should().BeFalse();
        responseJson.TryGetProperty("contacts", out _).Should().BeFalse();
        var keys = responseJson.GetProperty("jwks").GetProperty("keys");
        keys.GetArrayLength().Should().Be(1);
        keys[0].GetProperty("n").GetString().Should().Be(Base64UrlEncoder.Encode(publicKey.Modulus));
        keys[0].TryGetProperty("d", out _).Should().BeFalse();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("client_secret_basic")]
    [InlineData("client_secret_post")]
    [InlineData("none")]
    public async Task DynamicClientManagementEndpoint_WhenPOSTUsesInlineJwksWithoutPrivateKeyJwt_ShouldRejectRegistration(string? authMethod)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var rsa = RSA.Create(2048);
        var publicKey = rsa.ExportParameters(false);
        var request = new RegisterRequestDTO
        {
            RedirectUris = ["https://client.test/callback"],
            TokenEndpointAuthMethod = authMethod,
            JsonWebKeySet = JsonSerializer.SerializeToElement(new
            {
                keys = new[] { new { kty = "RSA", n = Base64UrlEncoder.Encode(publicKey.Modulus), e = Base64UrlEncoder.Encode(publicKey.Exponent) } }
            })
        };

        using var response = await _client.PostAsJsonAsync("connect/register", request, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        body.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
        body.RootElement.GetProperty("error_description").GetString().Should()
            .Be("jwks requires token_endpoint_auth_method to be 'private_key_jwt'.");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("client_secret_post")]
    [InlineData("private_key_jwt")]
    public async Task DynamicClientManagementEndpoint_WhenPOSTUsesJwksUri_ShouldRejectRegistration(string? authMethod)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var request = new RegisterRequestDTO
        {
            RedirectUris = ["https://client.test/callback"],
            TokenEndpointAuthMethod = authMethod,
            JsonWebKeySetUri = "https://client.test/jwks.json"
        };

        using var response = await _client.PostAsJsonAsync("connect/register", request, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        body.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
        body.RootElement.GetProperty("error_description").GetString().Should().Be("Unsupported metadata field: jwks_uri");
    }

    [Theory]
    [InlineData("private")]
    [InlineData("symmetric")]
    [InlineData("malformed")]
    [InlineData("encryption")]
    public async Task DynamicClientManagementEndpoint_WhenPOSTWithUnusableJwk_ShouldRejectRegistration(string keyKind)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var rsa = RSA.Create(2048);
        var publicKey = rsa.ExportParameters(keyKind == "private");
        var key = new Dictionary<string, string>
        {
            ["kty"] = "RSA", ["n"] = Base64UrlEncoder.Encode(publicKey.Modulus), ["e"] = Base64UrlEncoder.Encode(publicKey.Exponent)
        };
        switch (keyKind)
        {
            case "private":
                key["d"] = Base64UrlEncoder.Encode(publicKey.D);
                break;
            case "symmetric":
                key = new() { ["kty"] = "oct", ["k"] = "AQID" };
                break;
            case "malformed":
                key.Remove("n");
                break;
            case "encryption":
                key["use"] = "enc";
                break;
        }

        using var response = await _client.PostAsJsonAsync("connect/register", new RegisterRequestDTO
        {
            GrantTypes = ["client_credentials"],
            TokenEndpointAuthMethod = "private_key_jwt",
            JsonWebKeySet = JsonSerializer.SerializeToElement(new { keys = new[] { key } })
        }, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        body.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
    }

    [Theory]
    [InlineData("client_uri", "relative/path")]
    [InlineData("logo_uri", "file:///logo.png")]
    [InlineData("policy_uri#fr", "ftp://client.test/policy")]
    [InlineData("tos_uri", "   ")]
    public async Task DynamicClientManagementEndpoint_WhenDescriptiveUrlIsInvalid_ShouldRejectRegistration(string name, string value)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var request = new Dictionary<string, object> { ["grant_types"] = new[] { "client_credentials" }, [name] = value };

        using var response = await _client.PostAsJsonAsync("connect/register", request, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        body.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
        body.RootElement.GetProperty("error_description").GetString().Should().Contain(name);
    }

    [Theory]
    [InlineData("invalid_redirect_uri", "must be an absolute URI.")]
    [InlineData("http://client.test/callback", "must use HTTPS.")]
    [InlineData("https://client.test/callback#fragment", "must not contain a fragment.")]
    public async Task DynamicClientManagementEndpoint_WhenInvalidRedirectUri_ShouldReturn400(string redirectUri, string reason)
    {
        var registerRequest = new RegisterRequestDTO()
        {
            RedirectUris = [redirectUri],
            GrantTypes = ["authorization_code"]
        };
        var response = await _client.PostAsJsonAsync(
            "connect/register", 
            registerRequest, 
            TestContext.Current.CancellationToken);
        
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        
        var responseContent = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        responseContent.Should().NotBeNullOrEmpty();
        
        using var responseDocument = JsonDocument.Parse(responseContent);
        var errorResponseJson = responseDocument.RootElement;
        
        errorResponseJson.GetProperty("error").GetString().Should()
            .Be("invalid_redirect_uri");
        errorResponseJson.GetProperty("error_description").GetString().Should()
            .Be($"RedirectUri '{redirectUri}' {reason}");
    }
    
    [Theory]
    [InlineData(null, "authorization_code", "code")]
    [InlineData("client_credentials", "client_credentials", null)]
    [InlineData("hybrid", "hybrid", "code id_token")]
    public async Task DynamicClientManagementEndpoint_ValidGrantTypesAreRegistered(string? grantType, string expectedGrantType, string? responseType)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var request = new RegisterRequestDTO
        {
            GrantTypes = grantType is null ? null : [grantType],
            RedirectUris = responseType is null ? null : ["https://client.test/callback"]
        };
        using var response = await _client.PostAsJsonAsync("connect/register", request,
            new JsonSerializerOptions { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull }, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        body.RootElement.TryGetProperty("jwks", out _).Should().BeFalse();
        body.RootElement.TryGetProperty("jwks_uri", out _).Should().BeFalse();
        var grants = body.RootElement.GetProperty("grant_types");
        grants.GetArrayLength().Should().Be(1);
        grants[0].GetString().Should().Be(expectedGrantType);
        var responseTypes = body.RootElement.GetProperty("response_types").EnumerateArray().Select(type => type.GetString());
        responseTypes.Should().Equal(responseType is null ? [] : [responseType]);
    }

    [Theory]
    [InlineData("[]", "client_secret_basic")]
    [InlineData("[null]", "client_secret_basic")]
    [InlineData("[\"  \"]", "client_secret_basic")]
    [InlineData("[\"authorization_code\",\"authorization_code\"]", "client_secret_basic")]
    [InlineData("[\"authorization_code\",\"implicit\"]", "client_secret_basic")]
    [InlineData("[\"implicit\"]", "client_secret_basic")]
    [InlineData("[\"client_credentials\"]", "none")]
    public async Task DynamicClientManagementEndpoint_InvalidGrantTypesReturn400(string grantTypesJson, string authMethod)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var response = await _client.PostAsJsonAsync("connect/register", new RegisterRequestDTO
        {
            RedirectUris = ["https://client.test/callback"],
            GrantTypes = JsonSerializer.Deserialize<string[]>(grantTypesJson),
            TokenEndpointAuthMethod = authMethod
        }, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        body.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
    }

    [Fact]
    public async Task DynamicClientManagementEndpoint_WhenRedirectUriIsRequiredButMissing_ShouldReturn400()
    {
        var registerRequest = new RegisterRequestDTO
        {
            GrantTypes = ["authorization_code"]
        };
        
        var response = await _client.PostAsJsonAsync(
            "connect/register", 
            registerRequest, 
            TestContext.Current.CancellationToken);
        
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var responseContent = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        responseContent.Should().NotBeNullOrEmpty();
        
        using var responseDocument = JsonDocument.Parse(responseContent);
        var errorResponseJson = responseDocument.RootElement;
        
        errorResponseJson.GetProperty("error").GetString().Should()
            .Be("invalid_client_metadata");
        errorResponseJson.GetProperty("error_description").GetString().Should()
            .Be("redirect_uris must be provided.");
    }

    [Theory]
    [InlineData("\"not-a-jwt\"")]
    [InlineData("42")]
    public async Task DynamicClientManagementEndpoint_WhenSoftwareStatementIsMalformed_ShouldReturnInvalidSoftwareStatement(
        string softwareStatementJson)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var response = await _client.PostAsJsonAsync("connect/register", new
        {
            redirect_uris = new[] { "https://client.test/callback" },
            grant_types = new[] { "authorization_code" },
            software_statement = JsonSerializer.Deserialize<JsonElement>(softwareStatementJson)
        }, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var error = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        error.RootElement.GetProperty("error").GetString().Should().Be("invalid_software_statement");
    }

    [Fact]
    public async Task DynamicClientManagementEndpoint_WhenSoftwareStatementIssuerIsUnapproved_ShouldReturnUnapprovedSoftwareStatement()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var signingKey = RSA.Create(2048);
        using var response = await _client.PostAsJsonAsync("connect/register", new RegisterRequestDTO
        {
            RedirectUris = ["https://client.test/callback"],
            GrantTypes = ["authorization_code"],
            SoftwareStatement = CreateSignedSoftwareStatement(signingKey, "https://unapproved-issuer.test")
        }, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var error = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        error.RootElement.GetProperty("error").GetString().Should().Be("unapproved_software_statement");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DynamicClientManagementEndpoint_WhenPOSTSetsServerControlledMetadata_ShouldRejectIt(bool useSoftwareStatement)
    {
        const string issuer = "https://issuer.test";
        var cancellationToken = TestContext.Current.CancellationToken;
        using var signingKey = RSA.Create(2048);
        var publicKey = new RsaSecurityKey(signingKey.ExportParameters(false));
        using var factory = Factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.PostConfigure<DynamicClientManagementOptions>(options =>
            {
                options.AllowedAdditionalMetadataFields.Add("client_claims_prefix");
                options.SoftwareStatementSignatureValidationOptions.IssuerSigningKeys[issuer] = [publicKey];
            })));
        using var client = CreateClient(factory);
        var request = new RegisterRequestDTO
        {
            RedirectUris = ["https://client.test/callback"],
            GrantTypes = ["authorization_code"]
        };
        if (useSoftwareStatement)
        {
            request.SoftwareStatement = CreateSignedSoftwareStatement(
                signingKey, issuer, new Claim("client_claims_prefix", "caller-prefix"));
        }
        else
        {
            request.ClientClaimsPrefix = "caller-prefix";
            request.RequirePkce = false;
        }

        using var response = await client.PostAsJsonAsync("connect/register", request, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var error = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        error.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
        error.RootElement.GetProperty("error_description").GetString().Should().Contain("client_claims_prefix");
        error.RootElement.TryGetProperty("registration_access_token", out _).Should().BeFalse();
    }

    private static void ShouldContainRequestedMetadata(JsonElement responseJson, RegisterRequestDTO registerRequestDto)
    {
        var requestJson = JsonSerializer.SerializeToElement(
            registerRequestDto,
            new JsonSerializerOptions
            {
                DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
            });
        
        foreach (var expectedProperty in requestJson.EnumerateObject())
        {
            responseJson.TryGetProperty(expectedProperty.Name, out var actualProperty)
                .Should()
                .BeTrue($"the response should contain {expectedProperty.Name}");
            
            JsonElement.DeepEquals(actualProperty, expectedProperty.Value)
                .Should().BeTrue($"{expectedProperty.Name} should match the request");
        }
    }

    private static string CreateSignedSoftwareStatement(RSA signingRsa, string issuer, params Claim[] extraClaims)
    {
        var tokenHandler = new JwtSecurityTokenHandler();
        var token = tokenHandler.CreateJwtSecurityToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            NotBefore = DateTime.UtcNow.AddMinutes(-1),
            Expires = DateTime.UtcNow.AddMinutes(5),
            Subject = new ClaimsIdentity(
            [
                new Claim("client_name", "signed-client-name"),
                new Claim("software_statement", "not-the-original-statement"),
                new Claim("unknown_statement_metadata", "discard"),
                .. extraClaims
            ]),
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(signingRsa),
                SecurityAlgorithms.RsaSha256)
        });

        return tokenHandler.WriteToken(token);
    }
}
