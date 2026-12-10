// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement.Models;

namespace Open.IdentityServer.DynamicClientManagement.Stores.Default;

/// <summary>Stores registration access tokens in memory for the lifetime of the process.</summary>
public sealed class InMemoryDynamicClientManagementTokenStore : IDynamicClientManagementTokenRevocationStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, DynamicClientManagementToken> _tokens = new(StringComparer.Ordinal);
    private readonly HashSet<Guid> _ids = [];

    public Task StoreAsync(DynamicClientManagementToken token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        var hash = ValidateToken(token);
        lock (_lock)
        {
            cancellationToken.ThrowIfCancellationRequested();
            EnsureUnique(token.Id, hash);
            _tokens.Add(hash, token);
            _ids.Add(token.Id);
        }

        return Task.CompletedTask;
    }

    public Task<DynamicClientManagementToken?> FindAsync(
        string clientId, string tokenHash, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        var hash = NormalizeHash(tokenHash);
        lock (_lock)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(Find(clientId, hash));
        }
    }

    public Task<bool> ReplaceAsync(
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

        var replacementHash = ValidateToken(replacement);
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        var currentHash = NormalizeHash(currentTokenHash);
        lock (_lock)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var current = Find(clientId, currentHash);
            if (current is null)
            {
                return Task.FromResult(false);
            }

            var now = DateTimeOffset.UtcNow;
            if (replacement.RevokedAt.HasValue || replacement.ExpiresAt <= now)
            {
                throw new ArgumentException("The replacement token must be active.", nameof(replacement));
            }

            if (current.RevokedAt.HasValue || current.ExpiresAt <= now)
            {
                return Task.FromResult(false);
            }

            EnsureUnique(replacement.Id, replacementHash);
            _tokens[currentHash] = Revoke(current, now);
            _tokens.Add(replacementHash, replacement);
            _ids.Add(replacement.Id);
            return Task.FromResult(true);
        }
    }

    public Task<bool> RevokeAsync(
        string clientId, string tokenHash, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        var hash = NormalizeHash(tokenHash);
        lock (_lock)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var token = Find(clientId, hash);
            if (token is null || token.RevokedAt.HasValue)
            {
                return Task.FromResult(false);
            }

            _tokens[hash] = Revoke(token, DateTimeOffset.UtcNow);
            return Task.FromResult(true);
        }
    }

    /// <inheritdoc />
    public Task RevokeAllAsync(string clientId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        lock (_lock)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var now = DateTimeOffset.UtcNow;
            var tokens = _tokens.Where(entry => entry.Value.ClientId == clientId && entry.Value.RevokedAt is null).ToArray();
            foreach (var (hash, token) in tokens)
            {
                _tokens[hash] = Revoke(token, now);
            }
        }

        return Task.CompletedTask;
    }

    private DynamicClientManagementToken? Find(string clientId, string hash) =>
        _tokens.TryGetValue(hash, out var token) && string.Equals(token.ClientId, clientId, StringComparison.Ordinal)
            ? token
            : null;

    private void EnsureUnique(Guid id, string hash)
    {
        if (_ids.Contains(id) || _tokens.ContainsKey(hash))
        {
            throw new InvalidOperationException("The token identifier and hash must be unique.");
        }
    }

    private static string ValidateToken(DynamicClientManagementToken token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token.ClientId);
        if (token.ClientId.Length > 200)
        {
            throw new ArgumentException("Client ID cannot exceed 200 characters.", nameof(token));
        }

        return NormalizeHash(token.TokenHash);
    }

    private static string NormalizeHash(string tokenHash)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenHash);
        var hash = Convert.FromBase64String(tokenHash);
        if (hash.Length != 32)
        {
            throw new ArgumentException("The token hash must be a SHA-256 hash.", nameof(tokenHash));
        }

        return Convert.ToBase64String(hash);
    }

    private static DynamicClientManagementToken Revoke(DynamicClientManagementToken token, DateTimeOffset now) => new()
    {
        Id = token.Id,
        ClientId = token.ClientId,
        TokenHash = token.TokenHash,
        CreatedAt = token.CreatedAt,
        ExpiresAt = token.ExpiresAt,
        RevokedAt = now,
        LastUsedAt = token.LastUsedAt
    };
}
