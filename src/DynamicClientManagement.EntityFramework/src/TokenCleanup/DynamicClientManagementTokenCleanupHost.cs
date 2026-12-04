// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Options;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.TokenCleanup;

/// <summary>Periodically removes expired and revoked registration-token records.</summary>
public class DynamicClientManagementTokenCleanupHost : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly DynamicClientManagementTokenCleanupOptions _options;
    private readonly ILogger<DynamicClientManagementTokenCleanupHost> _logger;
    private readonly TimeProvider _clock;

    public DynamicClientManagementTokenCleanupHost(
        IServiceScopeFactory scopeFactory,
        IOptions<DynamicClientManagementTokenCleanupOptions> options,
        ILogger<DynamicClientManagementTokenCleanupHost> logger,
        TimeProvider? clock = null)
    {
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _clock = clock ?? TimeProvider.System;

        if (_options.EnableTokenCleanup && (_options.TokenCleanupInterval < 1 || _options.TokenCleanupBatchSize < 1))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Token cleanup interval and batch size must be at least 1.");
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.EnableTokenCleanup)
        {
            return;
        }

        var interval = TimeSpan.FromSeconds(_options.TokenCleanupInterval);
        try
        {
            if (_options.FuzzTokenCleanupStart)
            {
                await Delay(TimeSpan.FromSeconds(GetFuzzDelaySeconds()), stoppingToken);
            }

            var next = interval;
            while (!stoppingToken.IsCancellationRequested)
            {
                await Delay(next, stoppingToken);
                stoppingToken.ThrowIfCancellationRequested();
                var start = _clock.GetTimestamp();
                try
                {
                    await RemoveExpiredTokensAsync(stoppingToken);
                    _logger.LogInformation("Registration token cleanup completed");
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    _logger.LogError(exception, "Error removing expired or revoked registration tokens");
                }

                var elapsed = _clock.GetElapsedTime(start);
                next = interval - elapsed;
                if (next < TimeSpan.Zero)
                {
                    _logger.LogWarning("Registration token cleanup took {Elapsed}, longer than the interval {Interval}", elapsed, interval);
                    next = TimeSpan.Zero;
                }
            }

        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            _logger.LogDebug("Registration token cleanup stopped");
        }
    }

    /// <summary>Returns the random initial delay, in seconds.</summary>
    protected virtual int GetFuzzDelaySeconds() => Random.Shared.Next(_options.TokenCleanupInterval);

    /// <summary>Waits before a cleanup run.</summary>
    protected virtual Task Delay(TimeSpan delay, CancellationToken cancellationToken) =>
        Task.Delay(delay, _clock, cancellationToken);

    /// <summary>Runs a cleanup in a new service scope.</summary>
    protected virtual async Task RemoveExpiredTokensAsync(CancellationToken cancellationToken)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<DynamicClientManagementTokenCleanupService>();
        await service.RemoveExpiredTokensAsync(cancellationToken);
    }
}
