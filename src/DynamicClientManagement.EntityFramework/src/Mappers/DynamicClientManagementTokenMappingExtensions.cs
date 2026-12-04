// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement.Models;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.Mappers;

/// <summary>Mapping extension methods for registration access tokens.</summary>
public static class DynamicClientManagementTokenMappingExtensions
{
    extension(Entities.DynamicClientManagementToken tokenEntity)
    {
        /// <summary>Maps a persisted token to its model.</summary>
        public DynamicClientManagementToken ToModel()
        {
            ArgumentNullException.ThrowIfNull(tokenEntity);

            return new DynamicClientManagementToken
            {
                Id = tokenEntity.Id,
                ClientId = tokenEntity.ClientId,
                TokenHash = Convert.ToBase64String(tokenEntity.TokenHash),
                CreatedAt = new DateTimeOffset(tokenEntity.CreatedAtUtcTicks, TimeSpan.Zero),
                ExpiresAt = ToDateTimeOffset(tokenEntity.ExpiresAtUtcTicks),
                RevokedAt = ToDateTimeOffset(tokenEntity.RevokedAtUtcTicks),
                LastUsedAt = ToDateTimeOffset(tokenEntity.LastUsedAtUtcTicks)
            };
        }
    }

    extension(DynamicClientManagementToken tokenModel)
    {
        /// <summary>Maps a token model to its persisted entity.</summary>
        public Entities.DynamicClientManagementToken ToEntity()
        {
            ArgumentNullException.ThrowIfNull(tokenModel);
            ArgumentException.ThrowIfNullOrWhiteSpace(tokenModel.ClientId);
            if (tokenModel.ClientId.Length > 200)
            {
                throw new ArgumentException("Client ID cannot exceed 200 characters.", nameof(tokenModel));
            }

            return new Entities.DynamicClientManagementToken
            {
                Id = tokenModel.Id,
                ClientId = tokenModel.ClientId,
                TokenHash = ParseHash(tokenModel.TokenHash),
                CreatedAtUtcTicks = tokenModel.CreatedAt.UtcTicks,
                ExpiresAtUtcTicks = tokenModel.ExpiresAt?.UtcTicks,
                RevokedAtUtcTicks = tokenModel.RevokedAt?.UtcTicks,
                LastUsedAtUtcTicks = tokenModel.LastUsedAt?.UtcTicks
            };
        }
    }

    internal static byte[] ParseHash(string tokenHash)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenHash);
        var hash = Convert.FromBase64String(tokenHash);
        if (hash.Length != 32)
        {
            throw new ArgumentException("The token hash must be a SHA-256 hash.", nameof(tokenHash));
        }

        return hash;
    }

    private static DateTimeOffset? ToDateTimeOffset(long? ticks) =>
        ticks.HasValue ? new DateTimeOffset(ticks.Value, TimeSpan.Zero) : null;
}
