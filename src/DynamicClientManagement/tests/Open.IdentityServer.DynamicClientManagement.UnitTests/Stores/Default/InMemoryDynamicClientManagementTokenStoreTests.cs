// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Configuration.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.DynamicClientManagement.Stores.Default;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Stores.Default;

public class InMemoryDynamicClientManagementTokenStoreTests
{
    private static async Task<InMemoryDynamicClientManagementTokenStore> CreateSut(params DynamicClientManagementToken[] tokens)
    {
        InMemoryDynamicClientManagementTokenStore sut = new();
        foreach (var token in tokens)
        {
            await sut.StoreAsync(token, TestContext.Current.CancellationToken);
        }

        return sut;
    }

    [Fact]
    public async Task StoreAsync_WhenTokenDoesNotExist_ShouldStoreToken()
    {
        DynamicClientManagementToken token = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut();

        await sut.StoreAsync(token, TestContext.Current.CancellationToken);

        DynamicClientManagementToken? actual = await sut.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken);
        actual.Should().BeEquivalentTo(token);
    }

    [Fact]
    public async Task FindAsync_WhenTokenIsExpiredAndRevoked_ShouldReturnToken()
    {
        DynamicClientManagementToken token = CreateToken(expiresAt: DateTimeOffset.UtcNow.AddDays(-1), revokedAt: DateTimeOffset.UtcNow);
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        DynamicClientManagementToken? actual = await sut.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken);

        actual.Should().BeEquivalentTo(token);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FindAsync_WhenClientOrHashDoesNotMatch_ShouldReturnNull(bool wrongClient)
    {
        DynamicClientManagementToken token = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        DynamicClientManagementToken? actual = await sut.FindAsync(
            wrongClient ? "CLIENT" : token.ClientId,
            wrongClient ? token.TokenHash : CreateHash(),
            TestContext.Current.CancellationToken);

        actual.Should().BeNull();
    }

    [Fact]
    public async Task FindAsync_WhenHashContainsWhitespace_ShouldReturnMatchingToken()
    {
        DynamicClientManagementToken token = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        DynamicClientManagementToken? actual = await sut.FindAsync(token.ClientId, " " + token.TokenHash, TestContext.Current.CancellationToken);

        actual.Should().BeEquivalentTo(token);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task StoreAsync_WhenIdOrHashAlreadyExists_ShouldThrow(bool duplicateId)
    {
        DynamicClientManagementToken existing = CreateToken();
        DynamicClientManagementToken token = new()
        {
            Id = duplicateId ? existing.Id : Guid.NewGuid(),
            ClientId = "other",
            TokenHash = duplicateId ? CreateHash() : " " + existing.TokenHash
        };
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(existing);

        Func<Task> act = () => sut.StoreAsync(token, TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    [Theory]
    [InlineData("bad", typeof(FormatException))]
    [InlineData("AA==", typeof(ArgumentException))]
    public async Task FindAsync_WhenHashIsInvalid_ShouldThrow(string hash, Type exceptionType)
    {
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut();

        Func<Task> act = () => sut.FindAsync("client", hash, TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<Exception>().Where(ex => ex.GetType() == exceptionType);
    }

    [Fact]
    public async Task ReplaceAsync_WhenTokenIsActive_ShouldRevokeTokenAndStoreReplacement()
    {
        DynamicClientManagementToken token = CreateToken();
        DynamicClientManagementToken replacement = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        bool actual = await sut.ReplaceAsync(token.ClientId, token.TokenHash, replacement, TestContext.Current.CancellationToken);

        actual.Should().BeTrue();
        DynamicClientManagementToken? revoked = await sut.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken);
        revoked!.RevokedAt.Should().NotBeNull();
        revoked.Should().BeEquivalentTo(token, options => options.Excluding(x => x.RevokedAt));
        token.RevokedAt.Should().BeNull();
        (await sut.FindAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeEquivalentTo(replacement);
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("revoked")]
    [InlineData("missing")]
    [InlineData("wrong-client")]
    public async Task ReplaceAsync_WhenCurrentTokenIsMissingOrInactive_ShouldNotStoreReplacement(string scenario)
    {
        DynamicClientManagementToken token = CreateToken(
            expiresAt: scenario == "expired" ? DateTimeOffset.UtcNow.AddSeconds(-1) : null,
            revokedAt: scenario == "revoked" ? DateTimeOffset.UtcNow : null);
        DynamicClientManagementToken replacement = CreateToken(clientId: scenario == "wrong-client" ? "CLIENT" : "client");
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        bool actual = await sut.ReplaceAsync(replacement.ClientId,
            scenario == "missing" ? CreateHash() : token.TokenHash, replacement, TestContext.Current.CancellationToken);

        actual.Should().BeFalse();
        (await sut.FindAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeNull();
    }

    [Theory]
    [InlineData("wrong-client")]
    [InlineData("expired")]
    [InlineData("revoked")]
    public async Task ReplaceAsync_WhenReplacementIsInvalid_ShouldThrowWithoutRevokingCurrentToken(string scenario)
    {
        DynamicClientManagementToken token = CreateToken();
        DynamicClientManagementToken replacement = CreateToken(
            clientId: scenario == "wrong-client" ? "other" : "client",
            expiresAt: scenario == "expired" ? DateTimeOffset.UtcNow.AddMinutes(-1) : null,
            revokedAt: scenario == "revoked" ? DateTimeOffset.UtcNow : null);
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        Func<Task> act = () => sut.ReplaceAsync(token.ClientId, token.TokenHash, replacement, TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<ArgumentException>();
        (await sut.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().BeNull();
    }

    [Fact]
    public async Task ReplaceAsync_WhenReplacementHashAlreadyExists_ShouldNotRevokeCurrentToken()
    {
        DynamicClientManagementToken token = CreateToken();
        DynamicClientManagementToken existing = CreateToken();
        DynamicClientManagementToken replacement = new() { ClientId = "client", TokenHash = existing.TokenHash };
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token, existing);

        Func<Task> act = () => sut.ReplaceAsync(token.ClientId, token.TokenHash, replacement, TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<InvalidOperationException>();
        (await sut.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().BeNull();
        (await sut.ReplaceAsync(token.ClientId, token.TokenHash, CreateToken(), TestContext.Current.CancellationToken)).Should().BeTrue();
    }

    [Fact]
    public async Task ReplaceAsync_WhenTokenWasAlreadyReplaced_ShouldReturnFalse()
    {
        DynamicClientManagementToken token = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);
        await sut.ReplaceAsync(token.ClientId, token.TokenHash, CreateToken(), TestContext.Current.CancellationToken);
        DynamicClientManagementToken replacement = CreateToken();

        bool actual = await sut.ReplaceAsync(token.ClientId, token.TokenHash, replacement, TestContext.Current.CancellationToken);

        actual.Should().BeFalse();
        (await sut.FindAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeNull();
    }

    [Fact]
    public async Task ReplaceAsync_WhenCalledConcurrently_ShouldOnlyStoreOneReplacement()
    {
        DynamicClientManagementToken token = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        TaskCompletionSource start = new(TaskCreationOptions.RunContinuationsAsynchronously);
        DynamicClientManagementToken[] replacements = Enumerable.Range(0, 20).Select(_ => CreateToken()).ToArray();
        Task<bool>[] attempts = replacements.Select(replacement => Task.Run(async () =>
        {
            await start.Task;
            return await sut.ReplaceAsync(token.ClientId, token.TokenHash, replacement, cancellationToken);
        })).ToArray();

        start.SetResult();
        bool[] actual = await Task.WhenAll(attempts);

        actual.Count(x => x).Should().Be(1);
        DynamicClientManagementToken?[] found = await Task.WhenAll(
            replacements.Select(x => sut.FindAsync(x.ClientId, x.TokenHash, cancellationToken)));
        found.Count(x => x != null).Should().Be(1);
    }

    [Fact]
    public async Task RevokeAsync_WhenTokenExists_ShouldRevokeToken()
    {
        DynamicClientManagementToken token = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        bool actual = await sut.RevokeAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken);

        actual.Should().BeTrue();
        (await sut.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().NotBeNull();
    }

    [Fact]
    public async Task RevokeAsync_WhenTokenWasAlreadyRevoked_ShouldReturnFalse()
    {
        DynamicClientManagementToken token = CreateToken(revokedAt: DateTimeOffset.UtcNow);
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        bool actual = await sut.RevokeAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken);

        actual.Should().BeFalse();
    }

    [Fact]
    public async Task RevokeAsync_WhenClientDoesNotMatch_ShouldReturnFalse()
    {
        DynamicClientManagementToken token = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);

        bool actual = await sut.RevokeAsync("CLIENT", token.TokenHash, TestContext.Current.CancellationToken);

        actual.Should().BeFalse();
        (await sut.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().BeNull();
    }

    [Fact]
    public async Task StoreOperations_WhenCancelled_ShouldNotReadOrWrite()
    {
        DynamicClientManagementToken token = CreateToken();
        DynamicClientManagementToken newToken = CreateToken();
        DynamicClientManagementToken replacement = CreateToken();
        InMemoryDynamicClientManagementTokenStore sut = await CreateSut(token);
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();
        Func<Task> find = () => sut.FindAsync(token.ClientId, token.TokenHash, cancellation.Token);
        Func<Task> store = () => sut.StoreAsync(newToken, cancellation.Token);
        Func<Task> replace = () => sut.ReplaceAsync(token.ClientId, token.TokenHash, replacement, cancellation.Token);
        Func<Task> revoke = () => sut.RevokeAsync(token.ClientId, token.TokenHash, cancellation.Token);

        await find.Should().ThrowAsync<OperationCanceledException>();
        await store.Should().ThrowAsync<OperationCanceledException>();
        await replace.Should().ThrowAsync<OperationCanceledException>();
        await revoke.Should().ThrowAsync<OperationCanceledException>();
        (await sut.FindAsync(token.ClientId, token.TokenHash, TestContext.Current.CancellationToken))!.RevokedAt.Should().BeNull();
        (await sut.FindAsync(newToken.ClientId, newToken.TokenHash, TestContext.Current.CancellationToken)).Should().BeNull();
        (await sut.FindAsync(replacement.ClientId, replacement.TokenHash, TestContext.Current.CancellationToken)).Should().BeNull();
    }

    [Fact]
    public void AddDynamicClientManagement_WhenNoTokenStoreRegistered_ShouldUseSingletonInMemoryStore()
    {
        ServiceCollection services = new();
        services.AddDynamicClientManagement();
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope first = provider.CreateScope();
        using IServiceScope second = provider.CreateScope();

        IDynamicClientManagementTokenStore actual = first.ServiceProvider.GetRequiredService<IDynamicClientManagementTokenStore>();

        actual.Should().BeOfType<InMemoryDynamicClientManagementTokenStore>();
        second.ServiceProvider.GetRequiredService<IDynamicClientManagementTokenStore>().Should().BeSameAs(actual);
    }

    [Fact]
    public void AddDynamicClientManagement_WhenTokenStoreAlreadyRegistered_ShouldPreserveRegistration()
    {
        InMemoryDynamicClientManagementTokenStore existing = new();
        ServiceCollection services = new();
        services.AddSingleton<IDynamicClientManagementTokenStore>(existing);

        services.AddDynamicClientManagement();

        using ServiceProvider provider = services.BuildServiceProvider();
        provider.GetRequiredService<IDynamicClientManagementTokenStore>().Should().BeSameAs(existing);
    }

    private static DynamicClientManagementToken CreateToken(
        string clientId = "client", DateTimeOffset? expiresAt = null, DateTimeOffset? revokedAt = null) => new()
    {
        ClientId = clientId,
        TokenHash = CreateHash(),
        ExpiresAt = expiresAt,
        RevokedAt = revokedAt,
        LastUsedAt = DateTimeOffset.UtcNow.AddMinutes(-1)
    };

    private static string CreateHash() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
}
