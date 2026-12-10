// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Configuration.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.Models;
using Open.IdentityServer.Stores;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Stores.Default;

public class InMemoryDynamicClientManagementStoreTests
{
    [Fact]
    public async Task update_client_should_replace_only_an_existing_client_with_the_exact_id()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var services = new ServiceCollection().AddDynamicClientManagement().BuildServiceProvider(validateScopes: true);
        using var scope = services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IDynamicClientManagementStore>();
        var reader = scope.ServiceProvider.GetRequiredService<IClientStore>();
        reader.Should().BeSameAs(store);
        var original = new Client { ClientId = "client", ClientName = "Original" };
        var other = new Client { ClientId = "other" };
        await store.RegisterClientAsync(original, cancellationToken);
        await store.RegisterClientAsync(other, cancellationToken);

        (await store.UpdateClientAsync(new Client { ClientId = "Client" }, cancellationToken)).Should().BeFalse();
        var replacement = new Client { ClientId = "client", ClientName = "Updated" };
        (await store.UpdateClientAsync(replacement, cancellationToken)).Should().BeTrue();

        (await reader.FindClientByIdAsync(original.ClientId)).Should().BeSameAs(replacement);
        (await reader.FindClientByIdAsync(other.ClientId)).Should().BeSameAs(other);
        services.GetRequiredService<ICollection<Client>>().Should().HaveCount(2);
    }
}
