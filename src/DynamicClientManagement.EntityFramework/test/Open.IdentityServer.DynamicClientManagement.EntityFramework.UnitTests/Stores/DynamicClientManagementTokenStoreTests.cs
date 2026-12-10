// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using AwesomeAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Configuration;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.DbContexts;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Stores;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Stores;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.UnitTests.Stores;

public class DynamicClientManagementTokenStoreTests
{
    [Fact]
    public async Task migration_and_store_round_trip_token_metadata()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        context.Database.HasPendingModelChanges().Should().BeFalse();
        await context.Database.MigrateAsync(TestContext.Current.CancellationToken);
        var token = TokenWithValues();
        var store = new DynamicClientManagementTokenStore(context);

        await store.StoreAsync(token, TestContext.Current.CancellationToken);
        var found = await store.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken);

        found.Should().BeEquivalentTo(token);
        (await store.FindAsync("CLIENT", token.TokenHash, TestContext.Current.CancellationToken)).Should().BeNull();
        (await store.FindAsync(token.ClientId, NewHash(), TestContext.Current.CancellationToken)).Should().BeNull();
    }

    [Fact]
    public async Task revoke_is_scoped_to_client_and_is_idempotent()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync(TestContext.Current.CancellationToken);
        var token = NewToken();
        var store = new DynamicClientManagementTokenStore(context);
        await store.StoreAsync(token, TestContext.Current.CancellationToken);

        (await store.RevokeAsync("CLIENT", token.TokenHash, TestContext.Current.CancellationToken)).Should().BeFalse();
        (await store.RevokeAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken)).Should().BeTrue();
        (await store.RevokeAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken)).Should().BeFalse();
        (await store.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().NotBeNull();
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("revoked")]
    [InlineData("missing")]
    [InlineData("wrong-client")]
    public async Task replace_does_not_issue_for_inactive_or_wrong_token(string scenario)
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync(TestContext.Current.CancellationToken);
        var token = new DynamicClientManagementToken
        {
            ClientId = "client",
            TokenHash = NewHash(),
            ExpiresAt = scenario == "expired" ? DateTimeOffset.UtcNow.AddSeconds(-1) : null,
            RevokedAt = scenario == "revoked" ? DateTimeOffset.UtcNow : null
        };
        var store = new DynamicClientManagementTokenStore(context);
        await store.StoreAsync(token, TestContext.Current.CancellationToken);
        var replacement = NewToken();

        var replaced = await store.ReplaceAsync(
            scenario == "wrong-client" ? "CLIENT" : token.ClientId,
            scenario == "missing" ? NewHash() : token.TokenHash,
            scenario == "wrong-client"
                ? new DynamicClientManagementToken { ClientId = "CLIENT", TokenHash = replacement.TokenHash }
                : replacement,
            TestContext.Current.CancellationToken);

        replaced.Should().BeFalse();
        (await store.FindAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeNull();
        (await context.Tokens.CountAsync(TestContext.Current.CancellationToken)).Should().Be(1);
    }

    [Fact]
    public async Task replace_revokes_previous_token_and_only_succeeds_once()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync(TestContext.Current.CancellationToken);
        var token = NewToken();
        var replacement = NewToken();
        var store = new DynamicClientManagementTokenStore(context);
        await store.StoreAsync(token, TestContext.Current.CancellationToken);

        (await store.ReplaceAsync(token.ClientId, token.TokenHash, replacement, TestContext.Current.CancellationToken)).Should().BeTrue();
        (await store.ReplaceAsync(token.ClientId, token.TokenHash, NewToken(), TestContext.Current.CancellationToken)).Should().BeFalse();
        (await store.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().NotBeNull();
        (await store.FindAsync(token.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeEquivalentTo(replacement);
        (await context.Tokens.CountAsync(TestContext.Current.CancellationToken)).Should().Be(2);
    }

    [Fact]
    public async Task failed_replacement_rolls_back_revocation()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync(TestContext.Current.CancellationToken);
        var token = NewToken();
        var existing = NewToken();
        var duplicate = new DynamicClientManagementToken { ClientId = "client", TokenHash = existing.TokenHash };
        var store = new DynamicClientManagementTokenStore(context);
        await store.StoreAsync(token, TestContext.Current.CancellationToken);
        await store.StoreAsync(existing, TestContext.Current.CancellationToken);

        var action = () => store.ReplaceAsync(token.ClientId, token.TokenHash, duplicate, TestContext.Current.CancellationToken);
        await action.Should().ThrowAsync<DbUpdateException>();

        (await store.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().BeNull();
        (await store.ReplaceAsync(token.ClientId, token.TokenHash, NewToken(), TestContext.Current.CancellationToken)).Should().BeTrue();
    }

    [Fact]
    public async Task replacement_must_belong_to_same_client_and_be_active()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync(TestContext.Current.CancellationToken);
        var token = NewToken();
        var store = new DynamicClientManagementTokenStore(context);
        await store.StoreAsync(token, TestContext.Current.CancellationToken);

        var wrongClient = new DynamicClientManagementToken { ClientId = "other", TokenHash = NewHash() };
        var expired = new DynamicClientManagementToken
        {
            ClientId = token.ClientId, TokenHash = NewHash(), ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1)
        };
        var revoked = new DynamicClientManagementToken
        {
            ClientId = token.ClientId, TokenHash = NewHash(), RevokedAt = DateTimeOffset.UtcNow
        };
        Func<Task> replaceWrongClient = () => store.ReplaceAsync(token.ClientId, token.TokenHash, wrongClient, TestContext.Current.CancellationToken);
        Func<Task> replaceExpired = () => store.ReplaceAsync(token.ClientId, token.TokenHash, expired, TestContext.Current.CancellationToken);
        Func<Task> replaceRevoked = () => store.ReplaceAsync(token.ClientId, token.TokenHash, revoked, TestContext.Current.CancellationToken);
        await replaceWrongClient.Should().ThrowAsync<ArgumentException>();
        await replaceExpired.Should().ThrowAsync<ArgumentException>();
        await replaceRevoked.Should().ThrowAsync<ArgumentException>();
        (await store.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().BeNull();
    }

    [Fact]
    public async Task token_hashes_must_be_valid_sha256_values_and_unique()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync(TestContext.Current.CancellationToken);
        var store = new DynamicClientManagementTokenStore(context);
        var token = NewToken();
        await store.StoreAsync(token, TestContext.Current.CancellationToken);

        Func<Task> malformedHash = () => store.FindAsync(token.ClientId, "bad", TestContext.Current.CancellationToken);
        Func<Task> shortHash = () => store.FindAsync(token.ClientId, Convert.ToBase64String(new byte[1]), TestContext.Current.CancellationToken);
        await malformedHash.Should().ThrowAsync<FormatException>();
        await shortHash.Should().ThrowAsync<ArgumentException>();
        var duplicateHash = new DynamicClientManagementToken { ClientId = "other", TokenHash = token.TokenHash };
        Func<Task> storeDuplicate = () => store.StoreAsync(duplicateHash, TestContext.Current.CancellationToken);
        await storeDuplicate.Should().ThrowAsync<DbUpdateException>();
        await store.StoreAsync(NewToken(), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task replacing_in_separate_contexts_can_only_succeed_once()
    {
        await using var connection = await OpenConnectionAsync();
        await using var firstContext = CreateContext(connection);
        await firstContext.Database.MigrateAsync(TestContext.Current.CancellationToken);
        await using var secondContext = CreateContext(connection);
        var token = NewToken();
        var first = new DynamicClientManagementTokenStore(firstContext);
        var second = new DynamicClientManagementTokenStore(secondContext);
        await first.StoreAsync(token, TestContext.Current.CancellationToken);
        var firstReplacement = NewToken();
        var secondReplacement = NewToken();

        (await second.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken)).Should().NotBeNull();
        (await first.ReplaceAsync(token.ClientId, token.TokenHash, firstReplacement, TestContext.Current.CancellationToken)).Should().BeTrue();
        (await second.ReplaceAsync(token.ClientId, token.TokenHash, secondReplacement, TestContext.Current.CancellationToken)).Should().BeFalse();
        (await second.FindAsync(token.ClientId, secondReplacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeNull();
    }

    [Theory]
    [InlineData("replace", "revoked")]
    [InlineData("replace", "expired")]
    [InlineData("replace", "deleted")]
    [InlineData("replace", "extended")]
    [InlineData("revoke", "revoked")]
    [InlineData("revoke", "deleted")]
    [InlineData("revoke", "extended")]
    public async Task concurrent_changes_are_rechecked_before_writing(string operation, string change)
    {
        await using var connection = await OpenConnectionAsync();
        await using var competingContext = CreateContext(connection);
        await competingContext.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
        var interceptor = new BeforeSaveInterceptor();
        var options = new DbContextOptionsBuilder<DynamicClientManagementTokenDbContext>()
            .UseSqlite(connection)
            .AddInterceptors(interceptor)
            .Options;
        await using var context = new DynamicClientManagementTokenDbContext(options);
        var store = new DynamicClientManagementTokenStore(context);
        var token = NewToken();
        var replacement = NewToken();
        await store.StoreAsync(token, TestContext.Current.CancellationToken);

        interceptor.BeforeSave = async cancellationToken =>
        {
            var other = await competingContext.Tokens.SingleAsync(cancellationToken);
            switch (change)
            {
                case "revoked":
                    other.RevokedAtUtcTicks = DateTimeOffset.UtcNow.UtcTicks;
                    break;
                case "expired":
                    other.ExpiresAtUtcTicks = DateTimeOffset.UtcNow.AddMinutes(-1).UtcTicks;
                    break;
                case "extended":
                    other.ExpiresAtUtcTicks = DateTimeOffset.UtcNow.AddMinutes(10).UtcTicks;
                    break;
                case "deleted":
                    competingContext.Tokens.Remove(other);
                    break;
            }
            await competingContext.SaveChangesAsync(cancellationToken);
        };

        Func<Task<bool>> update = () => operation == "replace"
            ? store.ReplaceAsync(token.ClientId, token.TokenHash, replacement, TestContext.Current.CancellationToken)
            : store.RevokeAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken);
        if (change == "extended")
        {
            await update.Should().ThrowAsync<DbUpdateConcurrencyException>();
        }
        else
        {
            (await update()).Should().BeFalse();
        }
        var found = await store.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken);
        if (change == "deleted")
        {
            found.Should().BeNull();
        }
        else
        {
            found!.RevokedAt.HasValue.Should().Be(change == "revoked");
        }
        (await store.FindAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeNull();
        (await context.Tokens.CountAsync(TestContext.Current.CancellationToken))
            .Should().Be(change == "deleted" ? 0 : 1);

        if (change == "extended")
        {
            (await update()).Should().BeTrue();
        }
    }

    [Fact]
    public async Task replacement_save_failure_does_not_leave_the_current_token_revoked()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
        var store = new DynamicClientManagementTokenStore(context);
        var token = NewToken();
        var existing = NewToken();
        await store.StoreAsync(token, TestContext.Current.CancellationToken);
        await store.StoreAsync(existing, TestContext.Current.CancellationToken);

        var duplicate = new DynamicClientManagementToken { ClientId = token.ClientId, TokenHash = existing.TokenHash };
        Func<Task> replace = () => store.ReplaceAsync(token.ClientId, token.TokenHash, duplicate, TestContext.Current.CancellationToken);
        await replace.Should().ThrowAsync<DbUpdateException>();

        (await store.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().BeNull();
        (await store.ReplaceAsync(token.ClientId, token.TokenHash, NewToken(), TestContext.Current.CancellationToken)).Should().BeTrue();
    }

    [Fact]
    public async Task replacement_and_revocation_are_single_use()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
        var store = new DynamicClientManagementTokenStore(context);
        var token = NewToken();
        var replacement = NewToken();
        await store.StoreAsync(token, TestContext.Current.CancellationToken);

        (await store.ReplaceAsync(token.ClientId, token.TokenHash, replacement, TestContext.Current.CancellationToken)).Should().BeTrue();
        (await store.ReplaceAsync(token.ClientId, token.TokenHash, NewToken(), TestContext.Current.CancellationToken)).Should().BeFalse();
        (await store.RevokeAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeTrue();
        (await store.RevokeAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeFalse();
        (await store.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().NotBeNull();
        (await store.FindAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().NotBeNull();
    }

    [Fact]
    public async Task cancelled_operations_do_not_write()
    {
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync(TestContext.Current.CancellationToken);
        var store = new DynamicClientManagementTokenStore(context);
        var token = NewToken();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        Func<Task> action = () => store.StoreAsync(token, cancellation.Token);
        await action.Should().ThrowAsync<OperationCanceledException>();
        (await context.Tokens.CountAsync(TestContext.Current.CancellationToken)).Should().Be(0);
    }

    [Fact]
    public async Task registration_resolves_ef_store()
    {
        await using var connection = await OpenConnectionAsync();
        var services = new ServiceCollection();
        services.AddDynamicClientManagementTokenStore(options => options.UseSqlite(connection));
        await using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        scope.ServiceProvider.GetRequiredService<IDynamicClientManagementTokenStore>()
            .Should().BeOfType<DynamicClientManagementTokenStore>();
    }

    [Theory]
    [InlineData("sqlite")]
    [InlineData("sqlserver")]
    [InlineData("postgresql")]
    public void migration_snapshot_matches_model_and_generates_script(string provider)
    {
        var options = new DbContextOptionsBuilder<DynamicClientManagementTokenDbContext>();
        switch (provider)
        {
            case "sqlite":
                options.UseSqlite("Data Source=:memory:");
                break;
            case "sqlserver":
                options.UseSqlServer("Server=localhost;Database=identity;Integrated Security=True;TrustServerCertificate=True");
                break;
            case "postgresql":
                options.UseNpgsql("Host=localhost;Database=identity");
                break;
        }

        using var context = new DynamicClientManagementTokenDbContext(options.Options);
        context.Database.HasPendingModelChanges().Should().BeFalse();
        context.GetService<IMigrator>().GenerateScript()
            .Should().Contain("DynamicClientManagementTokens");
    }

    [Fact]
    public async Task revoke_all_should_revoke_only_matching_client_tokens_and_keep_existing_revocation_times()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var connection = await OpenConnectionAsync();
        await using var context = CreateContext(connection);
        await context.Database.EnsureCreatedAsync(cancellationToken);
        var store = new DynamicClientManagementTokenStore(context);
        var first = NewToken();
        var second = NewToken();
        var revoked = TokenWithValues();
        var other = new DynamicClientManagementToken { ClientId = "CLIENT", TokenHash = NewHash() };
        foreach (var token in new[] { first, second, revoked, other })
        {
            await store.StoreAsync(token, cancellationToken);
        }

        await store.RevokeAllAsync(first.ClientId, cancellationToken);

        (await store.FindAsync(first.ClientId, first.TokenHash, cancellationToken))!.RevokedAt.Should().NotBeNull();
        (await store.FindAsync(second.ClientId, second.TokenHash, cancellationToken))!.RevokedAt.Should().NotBeNull();
        (await store.FindAsync(revoked.ClientId, revoked.TokenHash, cancellationToken))!.RevokedAt.Should().Be(revoked.RevokedAt);
        (await store.FindAsync(other.ClientId, other.TokenHash, cancellationToken))!.RevokedAt.Should().BeNull();
    }

    private static DynamicClientManagementToken NewToken() =>
        new() { ClientId = "client", TokenHash = NewHash() };

    private static DynamicClientManagementToken TokenWithValues() => new()
    {
        ClientId = "client",
        TokenHash = NewHash(),
        CreatedAt = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.FromHours(2)).AddTicks(123),
        ExpiresAt = new DateTimeOffset(2027, 1, 2, 3, 4, 5, TimeSpan.Zero),
        RevokedAt = new DateTimeOffset(2026, 2, 2, 3, 4, 5, TimeSpan.Zero),
        LastUsedAt = new DateTimeOffset(2026, 1, 3, 3, 4, 5, TimeSpan.Zero)
    };

    private static string NewHash() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static async Task<SqliteConnection> OpenConnectionAsync()
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        return connection;
    }

    private static DynamicClientManagementTokenDbContext CreateContext(SqliteConnection connection) =>
        new(new DbContextOptionsBuilder<DynamicClientManagementTokenDbContext>().UseSqlite(connection).Options);

    private sealed class BeforeSaveInterceptor : SaveChangesInterceptor
    {
        public Func<CancellationToken, Task>? BeforeSave { get; set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            var callback = BeforeSave;
            BeforeSave = null;
            if (callback != null)
            {
                await callback(cancellationToken);
            }
            return result;
        }
    }
}
