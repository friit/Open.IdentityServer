// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Validation.Models;
using Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

namespace Open.IdentityServer.DynamicClientManagement.Validation.Default;

public class DefaultSoftwareStatementValidator : ISoftwareStatementValidator
{
    private const string JwksCacheKeyPrefix = "Open.IdentityServer.DynamicClientManagement.SoftwareStatementJwks";

    private readonly IOptions<DynamicClientManagementOptions> _options;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IMemoryCache _cache;
    private readonly ILogger<ISoftwareStatementValidator> _logger;
    private readonly JwtSecurityTokenHandler _tokenHandler = new();

    public DefaultSoftwareStatementValidator(
        IOptions<DynamicClientManagementOptions> options,
        IHttpClientFactory httpClientFactory,
        IMemoryCache cache,
        ILogger<ISoftwareStatementValidator> logger)
    {
        _options = options;
        _httpClientFactory = httpClientFactory;
        _cache = cache;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<SoftwareStatementValidationResult> ValidateAsync(JwtSecurityToken softwareStatement, CancellationToken cancellationToken)
    {
        _logger.LogTrace("Validating Software Statement");
        
        cancellationToken.ThrowIfCancellationRequested();

        if (softwareStatement.RawData is null)
        {
            _logger.LogError("Software Statement must contain a raw data string.");
            throw new ArgumentException("Software Statement must contain a raw data string.", nameof(softwareStatement));
        }

        if (string.IsNullOrWhiteSpace(softwareStatement.Issuer))
        {
            _logger.LogError("Software Statement Issuer is required.");
            return new SoftwareStatementValidationResult(
                softwareStatement,
                new SoftwareStatementIssuerRequiredError()
            );
        }
        
        var issuer = softwareStatement.Issuer;
        var validationOptions = _options.Value.SoftwareStatementSignatureValidationOptions;
        var hasConfiguredKeys = validationOptions.IssuerSigningKeys.TryGetValue(issuer, out var configuredKeys);
        var hasConfiguredJwks = validationOptions.IssuerJwksUris.TryGetValue(issuer, out var jwksUri);
        var isApprovedIssuer = hasConfiguredKeys || hasConfiguredJwks;
        if (!isApprovedIssuer)
        {
            _logger.LogWarning("Software Statement issuer is not approved: {issuer}", issuer);
            return new SoftwareStatementValidationResult(
                softwareStatement,
                new SoftwareStatementUnapprovedIssuerError(issuer));
        }

        var forceJwksRefresh = false;

        while (true)
        {
            var signingKeys = configuredKeys?.ToList() ?? [];
            if (jwksUri is not null)
            {
                var jwksKeys = await GetJsonWebKeySetKeysAsync(
                    issuer, jwksUri, validationOptions.JwksCacheDuration, forceJwksRefresh, cancellationToken);
                signingKeys.AddRange(jwksKeys);
            }

            if (signingKeys.Count == 0)
            {
                _logger.LogError("No signing keys found for Software Statement issuer: {issuer}", softwareStatement.Issuer);
                
                return new SoftwareStatementValidationResult(
                    softwareStatement,
                    new SoftwareStatementNoSigningKeysFoundError(softwareStatement.Issuer)
                );
            }

            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = issuer,
                ValidateAudience = false,
                RequireSignedTokens = true,
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = signingKeys,
                RequireExpirationTime = validationOptions.ValidateLifetime,
                ValidateLifetime = validationOptions.ValidateLifetime,
                ClockSkew = TimeSpan.Zero,
            };

            try
            {
                _tokenHandler.ValidateToken(
                    softwareStatement.RawData,
                    validationParameters,
                    out _);
            }
            catch (SecurityTokenExpiredException)
            {
                _logger.LogError("Software Statement has expired.");
                return new SoftwareStatementValidationResult(
                    softwareStatement,
                    new SoftwareStatementExpiredError()
                );
            }
            catch (SecurityTokenInvalidIssuerException)
            {
                _logger.LogError("Software Statement issuer is invalid.");
                return new SoftwareStatementValidationResult(
                    softwareStatement,
                    new SoftwareStatementInvalidIssuerError()
                );
            }
            catch (SecurityTokenInvalidLifetimeException)
            {
                _logger.LogError("Software Statement lifetime is invalid.");
                return new SoftwareStatementValidationResult(
                    softwareStatement,
                    new SoftwareStatementInvalidLifetimeError()
                );
            }
            catch (SecurityTokenInvalidSignatureException) when (!forceJwksRefresh && jwksUri is not null)
            {
                _logger.LogWarning("Software Statement signature is invalid. Refreshing JWKS.");
                forceJwksRefresh = true;
                continue;
            }
            catch (SecurityTokenInvalidSignatureException)
            {
                _logger.LogError("Software Statement signature is invalid.");
                return new SoftwareStatementValidationResult(
                    softwareStatement,
                    new SoftwareStatementInvalidSignatureError()
                );
            }
            catch (Exception exception)
            {
                _logger.LogError("Invalid Software Statement: {message}", exception.Message);
                return new SoftwareStatementValidationResult(
                    softwareStatement,
                    new SoftwareStatementInvalidError(exception.Message));
            }

            break;
        }
        
        return new SoftwareStatementValidationResult(softwareStatement);
    }

    private async Task<ICollection<SecurityKey>> GetJsonWebKeySetKeysAsync(
        string issuer,
        Uri jwksUri,
        TimeSpan cacheDuration,
        bool forceRefresh,
        CancellationToken cancellationToken)
    {
        var cacheKey = $"{JwksCacheKeyPrefix}:{issuer}";
        if (forceRefresh)
        {
            _cache.Remove(cacheKey);
        }

        try
        {
            var keys = await _cache.GetOrCreateAsync(cacheKey, async entry =>
            {
                entry.AbsoluteExpirationRelativeToNow = cacheDuration;

                var httpClient = _httpClientFactory.CreateClient();
                var jwks = await httpClient.GetStringAsync(jwksUri, cancellationToken);
                return (ICollection<SecurityKey>)new JsonWebKeySet(jwks).Keys
                    .Cast<SecurityKey>()
                    .ToList();
            });

            return keys ?? [];
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or ArgumentException or SecurityTokenException)
        {
            return [];
        }
    }
}
