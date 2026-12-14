// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Configuration.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.Models;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Stores.Default;

public class InMemoryDynamicClientManagementStoreTests
{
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
