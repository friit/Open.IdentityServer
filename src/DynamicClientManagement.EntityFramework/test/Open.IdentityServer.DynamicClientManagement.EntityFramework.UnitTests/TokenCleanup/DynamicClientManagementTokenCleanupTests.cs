// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Threading.Channels;
using AwesomeAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using OptionsFactory = Microsoft.Extensions.Options.Options;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Configuration;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.DbContexts;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Entities;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Options;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.TokenCleanup;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.UnitTests.TokenCleanup;

public class DynamicClientManagementTokenCleanupTests : IClassFixture<DynamicClientManagementTokenCleanupDatabaseFixture>
{
    public static TheoryData<DbContextOptions<DynamicClientManagementTokenDbContext>> TestDatabaseProvidersSupportExecuteDelete =>
        new() { DynamicClientManagementTokenCleanupDatabaseFixture.SqliteOptions };

    [Theory, MemberData(nameof(TestDatabaseProvidersSupportExecuteDelete))]
    public async Task cleanup_removes_expired_and_revoked_in_batches_and_preserves_active_tokens(
        DbContextOptions<DynamicClientManagementTokenDbContext> options)
    {
        var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var expired = Token(expires: now.AddTicks(-1));
        var expiresAtBoundary = Token(expires: now);
        var revoked = Token(revoked: now.AddMinutes(-1));
        var revokedAtBoundary = Token(revoked: now);
        var both = Token(expires: now.AddDays(-1), revoked: now.AddDays(-1));
        var noExpiry = Token();
        var futureExpiry = Token(expires: now.AddTicks(1));
        var futureRevocation = Token(revoked: now.AddTicks(1));
        await using (var context = new DynamicClientManagementTokenDbContext(options))
        {
            context.Tokens.AddRange(expired, expiresAtBoundary, revoked, revokedAtBoundary, both, noExpiry, futureExpiry, futureRevocation);
            await context.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        var logger = new CountingLogger<DynamicClientManagementTokenCleanupService>();
        await using (var context = new DynamicClientManagementTokenDbContext(options))
        {
            var service = new DynamicClientManagementTokenCleanupService(
                context,
                OptionsFactory.Create(new DynamicClientManagementTokenCleanupOptions { TokenCleanupBatchSize = 2 }),
                logger,
                new FixedClock(now));
            await service.RemoveExpiredTokensAsync(TestContext.Current.CancellationToken);
        }

        await using var verification = new DynamicClientManagementTokenDbContext(options);
        var remaining = await verification.Tokens.AsNoTracking().Select(x => x.Id).ToArrayAsync(TestContext.Current.CancellationToken);
        remaining.Should().BeEquivalentTo([noExpiry.Id, futureExpiry.Id, futureRevocation.Id]);
        logger.InformationCount.Should().Be(3);
    }

    [Fact]
    public async Task cleanup_propagates_database_errors_and_cancellation()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        var service = new DynamicClientManagementTokenCleanupService(
            context, OptionsFactory.Create(new DynamicClientManagementTokenCleanupOptions()),
            NullLogger<DynamicClientManagementTokenCleanupService>.Instance);
        Func<Task> missingTable = () => service.RemoveExpiredTokensAsync(TestContext.Current.CancellationToken);
        await missingTable.Should().ThrowAsync<SqliteException>();

        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        Func<Task> cancelled = () => service.RemoveExpiredTokensAsync(cancellation.Token);
        await cancelled.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public void cleanup_rejects_invalid_batch_size()
    {
        using var context = new DynamicClientManagementTokenDbContext(
            new DbContextOptionsBuilder<DynamicClientManagementTokenDbContext>().UseSqlite("Data Source=:memory:").Options);
        Action create = () => new DynamicClientManagementTokenCleanupService(
            context, OptionsFactory.Create(new DynamicClientManagementTokenCleanupOptions { TokenCleanupBatchSize = 0 }),
            NullLogger<DynamicClientManagementTokenCleanupService>.Instance);
        create.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public async Task host_is_registered_but_disabled_by_default()
    {
        var services = new ServiceCollection().AddLogging();
        services.AddDynamicClientManagementTokenStore(options => options.UseSqlite("Data Source=:memory:"));
        await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        var host = provider.GetServices<IHostedService>().OfType<DynamicClientManagementTokenCleanupHost>().Should().ContainSingle().Subject;

        await host.StartAsync(TestContext.Current.CancellationToken);
        await host.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await host.StopAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public void host_rejects_invalid_enabled_options()
    {
        var services = new ServiceCollection().AddLogging();
        services.AddDynamicClientManagementTokenStore(
            options => options.UseSqlite("Data Source=:memory:"),
            cleanup => { cleanup.EnableTokenCleanup = true; cleanup.TokenCleanupInterval = 0; });
        using var provider = services.BuildServiceProvider();
        Action resolve = () => provider.GetServices<IHostedService>().ToArray();
        resolve.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public async Task host_logs_failures_continues_and_cleans_up_with_a_scoped_context()
    {
        await using var connection = await OpenConnectionAsync();
        var hostLogger = new CountingLogger<DynamicClientManagementTokenCleanupHost>();
        var services = new ServiceCollection().AddLogging();
        services.AddSingleton<ILogger<DynamicClientManagementTokenCleanupHost>>(hostLogger);
        services.AddDynamicClientManagementTokenStore(
            options => options.UseSqlite(connection),
            cleanup =>
            {
                cleanup.EnableTokenCleanup = true;
                cleanup.TokenCleanupInterval = 1;
                cleanup.TokenCleanupBatchSize = 1;
                cleanup.FuzzTokenCleanupStart = false;
            });
        await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        using var host = new ControlledCleanupHost(
            provider.GetRequiredService<IServiceScopeFactory>(),
            provider.GetRequiredService<Microsoft.Extensions.Options.IOptions<DynamicClientManagementTokenCleanupOptions>>(),
            hostLogger);
        await host.StartAsync(TestContext.Current.CancellationToken);

        try
        {
            await host.RunNextAsync(TestContext.Current.CancellationToken);
            await hostLogger.ErrorObserved.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
            await using (var scope = provider.CreateAsyncScope())
            {
                var context = scope.ServiceProvider.GetRequiredService<DynamicClientManagementTokenDbContext>();
                await context.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
                context.Tokens.Add(Token(expires: DateTimeOffset.UtcNow.AddMinutes(-1)));
                await context.SaveChangesAsync(TestContext.Current.CancellationToken);
            }

            await host.RunNextAsync(TestContext.Current.CancellationToken);
            await hostLogger.InformationObserved.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
            await using var verifyScope = provider.CreateAsyncScope();
            var verifyContext = verifyScope.ServiceProvider.GetRequiredService<DynamicClientManagementTokenDbContext>();
            (await verifyContext.Tokens.CountAsync(TestContext.Current.CancellationToken)).Should().Be(0);
        }
        finally
        {
            await host.StopAsync(TestContext.Current.CancellationToken);
        }
    }

    private static DynamicClientManagementToken Token(DateTimeOffset? expires = null, DateTimeOffset? revoked = null) => new()
    {
        Id = Guid.NewGuid(),
        ClientId = "client",
        TokenHash = RandomNumberGenerator.GetBytes(32),
        CreatedAtUtcTicks = DateTimeOffset.UtcNow.UtcTicks,
        ExpiresAtUtcTicks = expires?.UtcTicks,
        RevokedAtUtcTicks = revoked?.UtcTicks
    };

    private static async Task<SqliteConnection> OpenConnectionAsync()
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        return connection;
    }

    private static DynamicClientManagementTokenDbContext CreateContext(SqliteConnection connection) =>
        new(new DbContextOptionsBuilder<DynamicClientManagementTokenDbContext>().UseSqlite(connection).Options);

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class ControlledCleanupHost(
        IServiceScopeFactory scopeFactory,
        Microsoft.Extensions.Options.IOptions<DynamicClientManagementTokenCleanupOptions> options,
        ILogger<DynamicClientManagementTokenCleanupHost> logger)
        : DynamicClientManagementTokenCleanupHost(scopeFactory, options, logger)
    {
        private readonly Channel<bool> _runs = Channel.CreateUnbounded<bool>();

        public ValueTask RunNextAsync(CancellationToken cancellationToken) => _runs.Writer.WriteAsync(true, cancellationToken);

        protected override async Task Delay(TimeSpan delay, CancellationToken cancellationToken) =>
            await _runs.Reader.ReadAsync(cancellationToken);
    }

    private sealed class CountingLogger<T> : ILogger<T>
    {
        private int _informationCount;
        public int InformationCount => _informationCount;
        public TaskCompletionSource InformationObserved { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ErrorObserved { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Information)
            {
                Interlocked.Increment(ref _informationCount);
                InformationObserved.TrySetResult();
            }
            if (logLevel == LogLevel.Error)
            {
                ErrorObserved.TrySetResult();
            }
        }
    }
}
