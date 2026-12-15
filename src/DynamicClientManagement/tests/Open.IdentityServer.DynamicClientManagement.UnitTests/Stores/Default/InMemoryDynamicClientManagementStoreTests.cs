// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Configuration.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.DynamicClientManagement.Stores.Default;
using Open.IdentityServer.Models;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Stores.Default;

public class InMemoryDynamicClientManagementStoreTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task update_client_replaces_only_the_client_with_the_exact_id(bool useList)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var existing = new Client { ClientId = "client", ClientName = "Original" };
        var other = new Client { ClientId = "other" };
        ICollection<Client> clients = useList ? new List<Client> { existing, other } : new HashSet<Client> { existing, other };
        var store = new InMemoryDynamicClientManagementStore(clients);
        var replacement = new Client { ClientId = "client", ClientName = "Replacement" };

        (await store.UpdateClientAsync(new Client { ClientId = "Client" }, cancellationToken)).Should().BeFalse();
        (await store.UpdateClientAsync(replacement, cancellationToken)).Should().BeTrue();

        (await store.FindClientByIdAsync("client")).Should().BeSameAs(replacement);
        (await store.FindClientByIdAsync("other")).Should().BeSameAs(other);
        clients.Should().HaveCount(2);
    }

    [Fact]
    public async Task update_client_observes_cancellation_before_changing_the_registration()
    {
        var existing = new Client { ClientId = "client" };
        var store = new InMemoryDynamicClientManagementStore(new List<Client> { existing });
        var canceledToken = new CancellationToken(canceled: true);

        Func<Task> update = () => store.UpdateClientAsync(new Client { ClientId = "client" }, canceledToken);

        await update.Should().ThrowAsync<OperationCanceledException>();
        (await store.FindClientByIdAsync("client")).Should().BeSameAs(existing);
    }

    [Fact]
    public async Task delete_client_should_remove_only_the_client_with_the_exact_id()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var services = new ServiceCollection().AddDynamicClientManagement().BuildServiceProvider(validateScopes: true);
        var clients = services.GetRequiredService<IDynamicClientManagementStore>();
        await clients.RegisterClientAsync(new Client { ClientId = "client" }, cancellationToken);
        await clients.RegisterClientAsync(new Client { ClientId = "other" }, cancellationToken);

        (await clients.DeleteClientAsync("Client", cancellationToken)).Should().BeFalse();
        (await clients.DeleteClientAsync("client", cancellationToken)).Should().BeTrue();
        (await clients.DeleteClientAsync("client", cancellationToken)).Should().BeFalse();

        (await clients.FindClientByIdAsync("client")).Should().BeNull();
        (await clients.FindClientByIdAsync("other")).Should().NotBeNull();
    }
}
