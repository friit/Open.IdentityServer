// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Exceptions;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.Models;
using Open.IdentityServer.Storage.Services;
using Open.IdentityServer.Stores;

namespace Open.IdentityServer.DynamicClientManagement.Services.Default;

public class DynamicClientManagementService : IDynamicClientManagementService
{
    private readonly IOptions<DynamicClientManagementOptions> _options;
    private readonly IRegistrationAccessTokenFactory? _tokenFactory;
    private readonly IDynamicClientManagementStore _clientStore;
    private readonly IDynamicClientManagementTokenStore _tokenStore;
    private readonly IPersistedGrantStore? _persistedGrantStore;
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
        : this(clientStore, tokenStore, metadataMapper, httpContextAccessor, options, logger, null)
    {
    }

    public DynamicClientManagementService(
        IDynamicClientManagementStore clientStore,
        IDynamicClientManagementTokenStore tokenStore,
        IMapClientMetadataDocumentToClient metadataMapper,
        IHttpContextAccessor httpContextAccessor,
        IOptions<DynamicClientManagementOptions> options,
        ILogger<DynamicClientManagementService> logger,
        IRegistrationAccessTokenFactory? tokenFactory,
        IPersistedGrantStore? persistedGrantStore = null)
    {
        _clientStore = clientStore;
        _tokenStore = tokenStore;
        _persistedGrantStore = persistedGrantStore;
        _metadataMapper = metadataMapper;
        _httpContextAccessor = httpContextAccessor;
        _options = options;
        _tokenFactory = tokenFactory;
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
        var (rawToken, token) = _tokenFactory?.Create(client.ClientId)
            ?? new DefaultRegistrationAccessTokenFactory(_options)
                .Create(client.ClientId, GenerateToken(client, requestDto));
        var clientProperties = new ClientPropertyAccessor(client);
        clientProperties.ClientIdIssuedAt = token.CreatedAt;

        await _tokenStore.StoreAsync(token, cancellationToken);

        try
        {
            await _clientStore.RegisterClientAsync(client, cancellationToken);
        }
        catch
        {
            try
            {
                await _tokenStore.RevokeAsync(client.ClientId, token.TokenHash, CancellationToken.None);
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
            ClientIdIssuedAt = token.CreatedAt,
            ClientSecretExpiresAt = generatedClientSecret is null ? null : DateTimeOffset.UnixEpoch,
            OriginalRequestDto = requestDto
        };
    }
    

    /// <inheritdoc />
    public async Task<bool> DeleteAsync(
        string clientId, string registrationAccessToken, CancellationToken cancellationToken = default)
    {
        if (await _clientStore.DeleteClientAsync(clientId, cancellationToken))
        {
            // The client has been removed, so a disconnected caller cannot cancel cleanup.
            try
            {
                await _tokenStore.RevokeAllAsync(clientId, CancellationToken.None);
            }
            catch (Exception exception)
            {
                _logger.LogWarning("Could not revoke registration access tokens for deleted client {ClientId}. {ExceptionType}",
                    clientId, exception.GetType().Name);
            }

            try
            {
                if (_persistedGrantStore is not null)
                {
                    await _persistedGrantStore.RemoveAllAsync(new PersistedGrantFilter { ClientId = clientId });
                }
            }
            catch (Exception exception)
            {
                _logger.LogWarning("Could not remove persisted grants for deleted client {ClientId}. {ExceptionType}",
                    clientId, exception.GetType().Name);
            }

            return true;
        }

        var tokenHash = RegistrationAccessTokenHash.Compute(registrationAccessToken);
        if (tokenHash is null)
        {
            return false;
        }

        try
        {
            await _tokenStore.RevokeAsync(clientId, tokenHash, CancellationToken.None);
        }
        catch (Exception exception)
        {
            _logger.LogWarning("Could not revoke a registration access token for a missing client. {ExceptionType}",
                exception.GetType().Name);
        }

        return false;
    }

    private string GetRegistrationClientUri(string clientId)
    {
        var request = _httpContextAccessor.HttpContext?.Request
            ?? throw new InvalidOperationException("No HTTP request is available for dynamic client registration.");
        var path = new PathString($"{_options.Value.RegisterPath.TrimEnd('/')}/{Uri.EscapeDataString(clientId)}");
        return UriHelper.BuildAbsolute(request.Scheme, request.Host, request.PathBase, path);
    }

    protected virtual (string raw, string hash) GenerateToken(Client client, RegisterRequestDTO requestDto)
    {
        var (token, tokenHash) = DefaultRegistrationAccessTokenFactory.GenerateToken();
        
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
