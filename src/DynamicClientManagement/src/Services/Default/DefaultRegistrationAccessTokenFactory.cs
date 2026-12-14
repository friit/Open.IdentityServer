// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Models;

namespace Open.IdentityServer.DynamicClientManagement.Services.Default;

/// <inheritdoc />
public sealed class DefaultRegistrationAccessTokenFactory(IOptions<DynamicClientManagementOptions> options)
    : IRegistrationAccessTokenFactory
{
    /// <inheritdoc />
    public (string BearerToken, DynamicClientManagementToken Record) Create(string clientId)
    {
        return Create(clientId, GenerateToken());
    }

    internal (string BearerToken, DynamicClientManagementToken Record) Create(
        string clientId, (string Raw, string Hash) token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        var issuedAt = DateTimeOffset.UtcNow;
        var lifetime = options.Value.RegistrationAccessTokenRotation.Lifetime;

        return (token.Raw, new DynamicClientManagementToken
        {
            ClientId = clientId,
            TokenHash = token.Hash,
            CreatedAt = issuedAt,
            ExpiresAt = lifetime is { } duration ? issuedAt.Add(duration) : null
        });
    }

    internal static (string Raw, string Hash) GenerateToken()
    {
        var tokenBytes = RandomNumberGenerator.GetBytes(32);
        return (WebEncoders.Base64UrlEncode(tokenBytes), Convert.ToBase64String(SHA256.HashData(tokenBytes)));
    }
}
