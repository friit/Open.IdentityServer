// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.DbContexts;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Options;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.TokenCleanup;

/// <summary>Removes expired and revoked registration-token records in batches.</summary>
public class DynamicClientManagementTokenCleanupService
{
    private readonly DynamicClientManagementTokenDbContext _context;
    private readonly DynamicClientManagementTokenCleanupOptions _options;
    private readonly ILogger<DynamicClientManagementTokenCleanupService> _logger;
    private readonly TimeProvider _clock;

    public DynamicClientManagementTokenCleanupService(
        DynamicClientManagementTokenDbContext context,
        IOptions<DynamicClientManagementTokenCleanupOptions> options,
        ILogger<DynamicClientManagementTokenCleanupService> logger,
        TimeProvider? clock = null)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _clock = clock ?? TimeProvider.System;
        if (_options.TokenCleanupBatchSize < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Token cleanup batch size must be at least 1.");
        }
    }

    /// <summary>Removes tokens expired or revoked at the start of this cleanup run.</summary>
    public virtual async Task RemoveExpiredTokensAsync(CancellationToken cancellationToken = default)
    {
        var cutoff = _clock.GetUtcNow().UtcTicks;
        int found;
        do
        {
            var ids = await _context.Tokens.AsNoTracking()
                .Where(x => x.ExpiresAtUtcTicks <= cutoff || x.RevokedAtUtcTicks <= cutoff)
                .OrderBy(x => x.Id)
                .Select(x => x.Id)
                .Take(_options.TokenCleanupBatchSize)
                .ToArrayAsync(cancellationToken);

            found = ids.Length;
            if (found > 0)
            {
                var removed = await _context.Tokens
                    .Where(x => ids.Contains(x.Id) &&
                                (x.ExpiresAtUtcTicks <= cutoff || x.RevokedAtUtcTicks <= cutoff))
                    .ExecuteDeleteAsync(cancellationToken);
                _logger.LogInformation("Removed {Count} expired or revoked registration tokens", removed);
            }
        } while (found == _options.TokenCleanupBatchSize);
    }
}
