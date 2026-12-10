// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Microsoft.EntityFrameworkCore;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.DbContexts;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Mappers;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Stores;
using TokenEntity = Open.IdentityServer.DynamicClientManagement.EntityFramework.Entities.DynamicClientManagementToken;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.Stores;

/// <summary>Entity Framework store for registration access tokens.</summary>
/// <remarks>
/// Concurrent changes that leave a token eligible cause a <see cref="DbUpdateConcurrencyException"/>
/// so the caller can decide whether to retry.
/// </remarks>
public sealed class DynamicClientManagementTokenStore : IDynamicClientManagementTokenRevocationStore
{
    private readonly DynamicClientManagementTokenDbContext _context;

    public DynamicClientManagementTokenStore(DynamicClientManagementTokenDbContext context)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
    }

    public async Task StoreAsync(DynamicClientManagementToken token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        var entity = token.ToEntity();
        _context.Tokens.Add(entity);
        try
        {
            await _context.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            _context.Entry(entity).State = EntityState.Detached;
        }
    }

    public async Task<DynamicClientManagementToken?> FindAsync(
        string clientId, string tokenHash, CancellationToken cancellationToken = default)
    {
        var entity = await FindEntityAsync(clientId, tokenHash, cancellationToken);
        return entity?.ToModel();
    }

    public async Task<bool> ReplaceAsync(
        string clientId,
        string currentTokenHash,
        DynamicClientManagementToken replacement,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(replacement);
        if (!string.Equals(clientId, replacement.ClientId, StringComparison.Ordinal))
        {
            throw new ArgumentException("The replacement must belong to the same client.", nameof(replacement));
        }

        var replacementEntity = replacement.ToEntity();
        var current = await FindEntityAsync(clientId, currentTokenHash, cancellationToken);
        if (current is null)
        {
            return false;
        }

        var now = DateTimeOffset.UtcNow.UtcTicks;
        if (replacementEntity.RevokedAtUtcTicks.HasValue ||
            replacementEntity.ExpiresAtUtcTicks <= now)
        {
            throw new ArgumentException("The replacement token must be active.", nameof(replacement));
        }

        if (current.RevokedAtUtcTicks.HasValue || current.ExpiresAtUtcTicks <= now)
        {
            return false;
        }

        _context.Attach(current);
        current.RevokedAtUtcTicks = now;
        _context.Tokens.Add(replacementEntity);
        try
        {
            await _context.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateConcurrencyException ex) when (ex.Entries.Any(x => x.Entity == current))
        {
            var latest = await FindEntityAsync(clientId, currentTokenHash, cancellationToken);
            if (latest is null || latest.RevokedAtUtcTicks.HasValue ||
                latest.ExpiresAtUtcTicks <= DateTimeOffset.UtcNow.UtcTicks)
            {
                return false;
            }

            throw;
        }
        finally
        {
            _context.Entry(current).State = EntityState.Detached;
            _context.Entry(replacementEntity).State = EntityState.Detached;
        }
    }

    public async Task<bool> RevokeAsync(
        string clientId, string tokenHash, CancellationToken cancellationToken = default)
    {
        var entity = await FindEntityAsync(clientId, tokenHash, cancellationToken);
        if (entity is null || entity.RevokedAtUtcTicks.HasValue)
        {
            return false;
        }

        _context.Attach(entity);
        entity.RevokedAtUtcTicks = DateTimeOffset.UtcNow.UtcTicks;
        try
        {
            await _context.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateConcurrencyException ex) when (ex.Entries.Any(x => x.Entity == entity))
        {
            var latest = await FindEntityAsync(clientId, tokenHash, cancellationToken);
            if (latest is null || latest.RevokedAtUtcTicks.HasValue)
            {
                return false;
            }

            throw;
        }
        finally
        {
            _context.Entry(entity).State = EntityState.Detached;
        }
    }

    /// <inheritdoc />
    public async Task RevokeAllAsync(string clientId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        var revokedAt = DateTimeOffset.UtcNow.UtcTicks;
        var candidates = _context.Tokens.AsNoTracking()
            .Where(token => token.ClientId == clientId && token.RevokedAtUtcTicks == null);

        // A concurrent replacement may have committed after a batch was selected.
        while (true)
        {
            var rows = await candidates.Select(token => new { token.Id, token.ClientId }).ToListAsync(cancellationToken);
            var ids = rows.Where(token => string.Equals(token.ClientId, clientId, StringComparison.Ordinal))
                .Select(token => token.Id).ToArray();
            if (ids.Length == 0)
            {
                return;
            }

            foreach (var batch in ids.Chunk(128))
            {
                await _context.Tokens.Where(token => batch.Contains(token.Id) && token.RevokedAtUtcTicks == null)
                    .ExecuteUpdateAsync(update => update.SetProperty(token => token.RevokedAtUtcTicks, revokedAt), cancellationToken);
            }
        }
    }

    private async Task<TokenEntity?> FindEntityAsync(
        string clientId, string tokenHash, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        var hash = DynamicClientManagementTokenMappingExtensions.ParseHash(tokenHash);
        var entity = await _context.Tokens.AsNoTracking()
            .SingleOrDefaultAsync(x => x.TokenHash == hash, cancellationToken);
        return entity is not null && string.Equals(entity.ClientId, clientId, StringComparison.Ordinal)
            ? entity
            : null;
    }
}
