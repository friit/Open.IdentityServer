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
using Open.IdentityServer.DynamicClientManagement.Generators;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Parser.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.DynamicClientManagement.Validation;
using Open.IdentityServer.Models;
using Open.IdentityServer.Storage.Services;
using Open.IdentityServer.Stores;

namespace Open.IdentityServer.DynamicClientManagement.Services.Default;

public class DynamicClientManagementService : IDynamicClientManagementService
{
    private readonly IOptions<DynamicClientManagementOptions> _options;
    private readonly IDynamicClientManagementTokenFactory? _tokenFactory;
    private readonly IDynamicClientManagementSecretGenerator _clientSecretGenerator;
    private readonly IDynamicClientManagementStore _clientStore;
    private readonly IDynamicClientManagementTokenStore _tokenStore;
    private readonly IPersistedGrantStore? _persistedGrantStore;
    private readonly IMapClientMetadataDocumentToClient _metadataMapper;
    private readonly IDynamicClientManagementValidator _validator;
    private readonly IDynamicClientManagementResponseGenerator _responseGenerator;
    private readonly ILogger<DynamicClientManagementService> _logger;
    private readonly IHttpContextAccessor _httpContextAccessor;

    public DynamicClientManagementService(
        IDynamicClientManagementStore clientStore,
        IDynamicClientManagementTokenStore tokenStore,
        IMapClientMetadataDocumentToClient metadataMapper,
        IHttpContextAccessor httpContextAccessor,
        IOptions<DynamicClientManagementOptions> options,
        ILogger<DynamicClientManagementService> logger,
        IDynamicClientManagementValidator validator,
        IDynamicClientManagementResponseGenerator responseGenerator,
        IDynamicClientManagementTokenFactory? tokenFactory = null,
        IPersistedGrantStore? persistedGrantStore = null,
        IDynamicClientManagementSecretGenerator? clientSecretGenerator = null)
    {
        _clientStore = clientStore;
        _tokenStore = tokenStore;
        _persistedGrantStore = persistedGrantStore;
        _metadataMapper = metadataMapper;
        _validator = validator;
        _responseGenerator = responseGenerator;
        _httpContextAccessor = httpContextAccessor;
        _options = options;
        _tokenFactory = tokenFactory;
        _clientSecretGenerator = clientSecretGenerator ?? new DefaultClientSecretGenerator();
        _logger = logger;
    }
    

    /// <inheritdoc />
    public async Task<DynamicClientManagementClientResult> RegisterAsync(
        RegistrationRequestParseResult request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var validationResult = await _validator.ValidateRegisterRequestAsync(request, cancellationToken);
        if (validationResult.IsError)
        {
            var errorDescription = string.Join(
                ",\n ",
                validationResult.Errors
                    .Select(error => error.ErrorDescription)
                    .Where(description => !string.IsNullOrWhiteSpace(description)));

            throw new InvalidDynamicClientManagementRequestException(
                validationResult.Errors[0].Error,
                string.IsNullOrWhiteSpace(errorDescription) ? null : errorDescription);
        }

        var requestDto = validationResult.RequestDto;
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

        var tokenEndpointAuthMethod = requestDto.TokenEndpointAuthMethod ?? Constants.TokenEndpointAuthMethod.ClientSecretBasic;
        var generatedClientSecret = GenerateClientSecret(tokenEndpointAuthMethod);
        client.ClientId = GenerateClientId();
        if (generatedClientSecret is not null)
        {
            client.ClientSecrets ??= [];
            client.ClientSecrets.Add(new Secret(HashSharedSecret(generatedClientSecret)));
        }

        var registrationClientUri = GetRegistrationClientUri(client.ClientId);
        var tokenCreation = _tokenFactory?.Create(client.ClientId)
            ?? new DefaultDynamicClientManagementTokenFactory(_options)
                .Create(client.ClientId, GenerateToken(client, requestDto));
        var token = tokenCreation.Record;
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
            RegistrationAccessToken = tokenCreation.BearerToken,
            RegistrationClientUri = registrationClientUri,
            ClientIdIssuedAt = token.CreatedAt,
            ClientSecretExpiresAt = generatedClientSecret is null ? null : DateTimeOffset.UnixEpoch,
            AppliedSoftwareStatement = request.SoftwareStatement?.RawData
        };
    }
    

    /// <inheritdoc />
    public async Task<ClientReadResponseDTO?> ReadAsync(
        string clientId, string registrationAccessToken, CancellationToken cancellationToken = default)
    {
        if (!await _validator.ValidateTokenAsync(clientId, registrationAccessToken, cancellationToken))
        {
            return null;
        }

        var client = await _clientStore.FindClientByIdAsync(clientId);
        if (client is null)
        {
            await RevokeMissingRegistrationTokenAsync(clientId, registrationAccessToken, cancellationToken);
            return null;
        }

        var response = await _responseGenerator.GenerateGetResponseAsync(client, cancellationToken);
        response = response with
        {
            ClientSecret = null,
            AdditionalMetadata = response.AdditionalMetadata
                ?.Where(property => !property.Key.Equals(Constants.ClientMetadata.ClientSecret, StringComparison.OrdinalIgnoreCase))
                .ToDictionary(property => property.Key, property => property.Value, StringComparer.Ordinal)
        };

        var responseToken = await RotateReadTokenIfDueAsync(clientId, registrationAccessToken, cancellationToken);
        return responseToken is null ? null : response with { RegistrationAccessToken = responseToken };
    }

    private async Task RevokeMissingRegistrationTokenAsync(
        string clientId, string registrationAccessToken, CancellationToken cancellationToken)
    {
        var tokenHash = RegistrationAccessTokenHash.Compute(registrationAccessToken);
        if (tokenHash is null)
        {
            return;
        }

        try
        {
            await _tokenStore.RevokeAsync(clientId, tokenHash, cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Could not revoke a registration access token for a missing client");
        }
    }

    private async Task<string?> RotateReadTokenIfDueAsync(
        string clientId, string registrationAccessToken, CancellationToken cancellationToken)
    {
        if (_options.Value.RegistrationAccessTokenRotation is not { EnableRotation: true, RotateAfter: { } rotateAfter })
        {
            return registrationAccessToken;
        }

        var tokenHash = RegistrationAccessTokenHash.Compute(registrationAccessToken);
        if (tokenHash is null)
        {
            return null;
        }

        var current = await _tokenStore.FindAsync(clientId, tokenHash, cancellationToken);
        var now = DateTimeOffset.UtcNow;
        if (current is null || current.RevokedAt.HasValue || current.ExpiresAt <= now)
        {
            return null;
        }

        if (now - current.CreatedAt < rotateAfter)
        {
            return registrationAccessToken;
        }

        var replacement = (_tokenFactory ?? new DefaultDynamicClientManagementTokenFactory(_options)).Create(clientId);
        return await _tokenStore.ReplaceAsync(clientId, tokenHash, replacement.Record, cancellationToken)
            ? replacement.BearerToken
            : null;
    }

    /// <inheritdoc />
    public async Task<bool> DeleteAsync(
        string clientId, string registrationAccessToken, CancellationToken cancellationToken = default)
    {
        if (!await _validator.ValidateTokenAsync(clientId, registrationAccessToken, cancellationToken))
        {
            return false;
        }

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
        var (token, tokenHash) = DefaultDynamicClientManagementTokenFactory.GenerateToken();
        
        return (token, tokenHash);
    }

    protected virtual string GenerateClientId()
    {
        return Guid.NewGuid().ToString();
    }
    
    protected virtual string? GenerateClientSecret(string tokenEndpointAuthMethod) =>
        tokenEndpointAuthMethod switch
        {
            Constants.TokenEndpointAuthMethod.None or Constants.TokenEndpointAuthMethod.PrivateKeyJwt => null,
            Constants.TokenEndpointAuthMethod.ClientSecretBasic or Constants.TokenEndpointAuthMethod.ClientSecretPost
                => _clientSecretGenerator.GenerateSharedSecret(),
            _ => throw new InvalidDynamicClientManagementRequestException(
                Constants.RegisterErrors.InvalidClientMetadata,
                $"token_endpoint_auth_method '{tokenEndpointAuthMethod}' is not supported.")
        };

    protected virtual string HashSharedSecret(string sharedSecret)
    {
        var bytes = Encoding.UTF8.GetBytes(sharedSecret);
        var hash = SHA256.HashData(bytes);

        return Convert.ToBase64String(hash);
    }
}
