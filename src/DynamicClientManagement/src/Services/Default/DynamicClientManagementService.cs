// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Exceptions;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.Models;
using Open.IdentityServer.Storage.Services;

namespace Open.IdentityServer.DynamicClientManagement.Services.Default;

public class DynamicClientManagementService : IDynamicClientManagementService
{
    private readonly DynamicClientManagementOptions _options;
    private readonly IDynamicClientManagementStore _clientStore;
    private readonly IDynamicClientManagementTokenStore _tokenStore;
    private readonly IMapClientMetadataDocumentToClient _metadataMapper;
    private readonly ILogger<DynamicClientManagementService> _logger;
    private readonly IHttpContextAccessor _httpContextAccessor;

    public DynamicClientManagementService(
        IDynamicClientManagementStore clientStore,
        IDynamicClientManagementTokenStore tokenStore,
        IMapClientMetadataDocumentToClient metadataMapper,
        IHttpContextAccessor httpContextAccessor,
        IOptions<DynamicClientManagementOptions> options,
        ILogger<DynamicClientManagementService> logger)
    {
        _clientStore = clientStore;
        _tokenStore = tokenStore;
        _metadataMapper = metadataMapper;
        _httpContextAccessor = httpContextAccessor;
        _options = options.Value;
        _logger = logger;
    }
    

    public async Task<DynamicClientManagementClientResult> RegisterAsync(RegisterRequestDTO requestDto, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        Client client;
        try
        {
            client = _metadataMapper.Map(requestDto);
        }
        catch (InvalidClientMetadataDocumentException ex)
        {
            throw new InvalidDynamicClientManagementRequestException(
                Constants.RegisterErrors.InvalidClientMetadata, ex.Message, innerException: ex);
        }

        var tokenEndpointAuthMethod = requestDto.TokenEndpointAuthMethod ?? "client_secret_basic";
        var generatedClientSecret = GenerateClientSecret(tokenEndpointAuthMethod);
        client.ClientId = GenerateClientId();
        if (generatedClientSecret is not null)
        {
            client.ClientSecrets ??= [];
            client.ClientSecrets.Add(new Secret(HashSharedSecret(generatedClientSecret)));
        }

        var registrationClientUri = GetRegistrationClientUri(client.ClientId);
        var (rawToken, tokenHash) = GenerateToken(client, requestDto);
        var clientIdIssuedAt = DateTimeOffset.UtcNow;
        var clientProperties = new ClientPropertyAccessor(client);
        clientProperties.ClientIdIssuedAt = clientIdIssuedAt;

        await _tokenStore.StoreAsync(new DynamicClientManagementToken
        {
            ClientId = client.ClientId,
            TokenHash = tokenHash,
            CreatedAt = clientIdIssuedAt
        }, cancellationToken);

        try
        {
            await _clientStore.RegisterClientAsync(client, cancellationToken);
        }
        catch
        {
            try
            {
                await _tokenStore.RevokeAsync(client.ClientId, tokenHash, CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not revoke the unpublished registration token for client {clientId}", client.ClientId);
            }

            throw;
        }

        _logger.LogDebug(
            "Registered dynamic client {clientId} using token endpoint auth method {tokenEndpointAuthMethod}.",
            client.ClientId,
            tokenEndpointAuthMethod);

        return new DynamicClientManagementClientResult
        {
            Client = client,
            ClientSecret = generatedClientSecret,
            RegistrationAccessToken = rawToken,
            RegistrationClientUri = registrationClientUri,
            ClientIdIssuedAt = clientIdIssuedAt,
            ClientSecretExpiresAt = generatedClientSecret is null ? null : DateTimeOffset.UnixEpoch,
            OriginalRequestDto = requestDto
        };
    }
    

    private string GetRegistrationClientUri(string clientId)
    {
        var request = _httpContextAccessor.HttpContext?.Request
            ?? throw new InvalidOperationException("No HTTP request is available for dynamic client registration.");
        var path = new PathString($"{_options.RegisterPath.TrimEnd('/')}/{Uri.EscapeDataString(clientId)}");
        return UriHelper.BuildAbsolute(request.Scheme, request.Host, request.PathBase, path);
    }

    protected virtual (string raw, string hash) GenerateToken(Client client, RegisterRequestDTO requestDto)
    {
        var tokenBytes = RandomNumberGenerator.GetBytes(32);
        var token = WebEncoders.Base64UrlEncode(tokenBytes);
        var tokenHash = Convert.ToBase64String(SHA256.HashData(tokenBytes));
        
        return (token, tokenHash);
    }

    protected virtual string GenerateClientId()
    {
        return Guid.NewGuid().ToString();
    }
    
    protected virtual string? GenerateClientSecret(string tokenEndpointAuthMethod)
    {
        
        return tokenEndpointAuthMethod switch{
            "none" => null,
            "client_secret_basic" or "client_secret_post" => Guid.NewGuid().ToString(),
            "private_key_jwt" => null,
            _ => throw new InvalidDynamicClientManagementRequestException(
                Constants.RegisterErrors.InvalidClientMetadata,
                $"token_endpoint_auth_method '{tokenEndpointAuthMethod}' is not supported.")
        };
    }

    protected virtual string HashSharedSecret(string sharedSecret)
    {
        var bytes = Encoding.UTF8.GetBytes(sharedSecret);
        var hash = SHA256.HashData(bytes);

        return Convert.ToBase64String(hash);
    }
}
