// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using AwesomeAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Open.IdentityServer.DynamicClientManagement.Configuration.DependencyInjection;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Configuration;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Stores;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.EntityFramework.DbContexts;
using Open.IdentityServer.EntityFramework.Entities;
using Open.IdentityServer.EntityFramework.Interfaces;
using Open.IdentityServer.EntityFramework.Options;
using Open.IdentityServer.EntityFramework.Storage;
using Open.IdentityServer.EntityFramework.Stores;
using Open.IdentityServer.Services;
using Open.IdentityServer.Stores;

using ClientEntity = Open.IdentityServer.EntityFramework.Entities.Client;
using ModelClient = Open.IdentityServer.Models.Client;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.UnitTests.Stores;

public class DynamicClientManagementStoreTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task authentication_should_find_clients_registered_through_the_ef_management_store(
        bool registerEfFirst, bool configureAuthenticationStore)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(cancellationToken);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(Mock.Of<ITelemetryService>());
        services.AddConfigurationDbContext(options => options.ConfigureDbContext = db => db.UseSqlite(connection));
        if (configureAuthenticationStore)
        {
            services.AddScoped<IClientStore, ClientStore>();
        }

        if (registerEfFirst)
        {
            services.AddDynamicClientManagementStore();
            services.AddDynamicClientManagement();
        }
        else
        {
            services.AddDynamicClientManagement();
            services.AddDynamicClientManagementStore();
        }

        using var provider = services.BuildServiceProvider(validateScopes: true);
        const string clientId = "registered-client";
        using (var registrationScope = provider.CreateScope())
        {
            var context = registrationScope.ServiceProvider.GetRequiredService<ConfigurationDbContext>();
            await context.Database.EnsureCreatedAsync(cancellationToken);
            var store = registrationScope.ServiceProvider.GetRequiredService<IDynamicClientManagementStore>();
            store.Should().BeOfType<DynamicClientManagementStore>();
            await store.RegisterClientAsync(new ModelClient { ClientId = clientId }, cancellationToken);
        }

        using var authenticationScope = provider.CreateScope();
        var authenticationStore = authenticationScope.ServiceProvider.GetRequiredService<IClientStore>();
        if (configureAuthenticationStore)
        {
            authenticationStore.Should().BeOfType<ClientStore>();
        }
        else
        {
            authenticationStore.Should().BeSameAs(
                authenticationScope.ServiceProvider.GetRequiredService<IDynamicClientManagementStore>());
        }

        var client = await authenticationStore.FindClientByIdAsync(clientId);
        client.Should().NotBeNull();
        client.ClientId.Should().Be(clientId);
    }


    [Fact]
    public async Task register_client_when_cancellation_requested_should_throw()
    {
        var clients = new List<ClientEntity>();
        var clientSet = CreateClientSet(clients);
        var context = CreateContext(clientSet.Object);
        var subject = CreateSubject(context.Object);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        var act = () => subject.RegisterClientAsync(
            new ModelClient { ClientId = "cancelled-client" },
            cancellation.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();

        context.Verify(x => x.SaveChangesAsync(), Times.Never);
    }

    [Fact]
    public async Task register_client_when_client_is_null_should_throw()
    {
        var clients = new List<ClientEntity>();
        var clientSet = CreateClientSet(clients);
        var context = CreateContext(clientSet.Object);
        var subject = CreateSubject(context.Object);

        var act = () => subject.RegisterClientAsync(null!, TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<ArgumentNullException>();

        context.Verify(x => x.SaveChangesAsync(), Times.Never);
    }

    [Fact]
    public async Task register_client_when_client_already_exists_should_throw()
    {
        var clients = new List<ClientEntity>
        {
            new() { ClientId = "duplicate-client" }
        };
        var clientSet = CreateClientSet(clients);
        var context = CreateContext(clientSet.Object);
        var subject = CreateSubject(context.Object);

        var act = () => subject.RegisterClientAsync(
            new ModelClient { ClientId = "duplicate-client" },
            TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<InvalidOperationException>();

        clientSet.Verify(x => x.Add(It.IsAny<ClientEntity>()), Times.Never);
        context.Verify(x => x.SaveChangesAsync(), Times.Never);
    }

    [Fact]
    public async Task register_client_when_client_does_not_exist_should_add_and_save()
    {
        var clients = new List<ClientEntity>();
        var clientSet = CreateClientSet(clients);
        var context = CreateContext(clientSet.Object);
        var subject = CreateSubject(context.Object);
        var client = new ModelClient
        {
            ClientId = "new-client",
            ClientName = "New Client"
        };

        await subject.RegisterClientAsync(client, TestContext.Current.CancellationToken);

        clients.Should().ContainSingle();
        clients[0].ClientId.Should().Be(client.ClientId);
        context.Verify(x => x.SaveChangesAsync(), Times.Once);
    }

    [Fact]
    public async Task update_client_should_replace_configuration_and_preserve_database_identity()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var connection = new SqliteConnection("Data Source=:memory:;Foreign Keys=True");
        await connection.OpenAsync(cancellationToken);
        await using var context = new ConfigurationDbContext(
            new DbContextOptionsBuilder<ConfigurationDbContext>().UseSqlite(connection).Options, new ConfigurationStoreOptions());
        await context.Database.EnsureCreatedAsync(cancellationToken);
        var subject = CreateSubject(context);
        const string clientId = "client";
        await subject.RegisterClientAsync(new ModelClient
        {
            ClientId = clientId,
            ClientName = "Original",
            ClientSecrets = [new Open.IdentityServer.Models.Secret("old-secret")],
            RedirectUris = ["https://client.test/keep", "https://client.test/remove"],
            Properties = new Dictionary<string, string> { ["metadata"] = "old", ["remove"] = "value" }
        }, cancellationToken);
        await subject.RegisterClientAsync(new ModelClient { ClientId = "other" }, cancellationToken);
        var original = await context.Clients.SingleAsync(row => row.ClientId == clientId, cancellationToken);
        var originalId = original.Id;
        var created = original.Created;
        original.NonEditable = true;
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        (await subject.UpdateClientAsync(new ModelClient { ClientId = "Client" }, cancellationToken)).Should().BeFalse();
        (await subject.UpdateClientAsync(new ModelClient
        {
            ClientId = clientId,
            ClientName = "Updated",
            ClientSecrets = [new Open.IdentityServer.Models.Secret("new-secret")],
            RedirectUris = ["https://client.test/keep", "https://client.test/add"],
            Properties = new Dictionary<string, string> { ["metadata"] = "new", ["add"] = "value" }
        }, cancellationToken)).Should().BeTrue();

        context.ChangeTracker.Clear();
        var updated = await subject.FindClientByIdAsync(clientId);
        updated.ClientName.Should().Be("Updated");
        updated.ClientSecrets.Select(secret => secret.Value).Should().Equal("new-secret");
        updated.RedirectUris.Should().BeEquivalentTo(new[] { "https://client.test/keep", "https://client.test/add" });
        updated.Properties.Should().BeEquivalentTo(new Dictionary<string, string> { ["metadata"] = "new", ["add"] = "value" });
        var row = await context.Clients.AsNoTracking().SingleAsync(candidate => candidate.ClientId == clientId, cancellationToken);
        row.Id.Should().Be(originalId);
        row.Created.Should().Be(created);
        row.Updated.Should().NotBeNull();
        row.NonEditable.Should().BeTrue();
        (await context.Clients.CountAsync(cancellationToken)).Should().Be(2);
    }

    [Fact]
    public async Task delete_client_should_remove_dependent_records_for_only_the_matching_client()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var connection = new SqliteConnection("Data Source=:memory:;Foreign Keys=True");
        await connection.OpenAsync(cancellationToken);
        await using var context = new ConfigurationDbContext(
            new DbContextOptionsBuilder<ConfigurationDbContext>().UseSqlite(connection).Options, new ConfigurationStoreOptions());
        await context.Database.EnsureCreatedAsync(cancellationToken);
        var subject = CreateSubject(context);
        var client = new ModelClient
        {
            ClientId = "client-to-delete",
            ClientSecrets = [new Open.IdentityServer.Models.Secret("secret")],
            Properties = new Dictionary<string, string> { ["metadata"] = "value" }
        };
        await subject.RegisterClientAsync(client, cancellationToken);
        await subject.RegisterClientAsync(new ModelClient { ClientId = "other-client" }, cancellationToken);

        (await subject.DeleteClientAsync(client.ClientId.ToUpperInvariant(), cancellationToken)).Should().BeFalse();
        (await subject.DeleteClientAsync(client.ClientId, cancellationToken)).Should().BeTrue();
        (await subject.DeleteClientAsync(client.ClientId, cancellationToken)).Should().BeFalse();

        (await context.Clients.Select(row => row.ClientId).ToListAsync(cancellationToken)).Should().Equal("other-client");
        (await context.Set<ClientSecret>().AnyAsync(cancellationToken)).Should().BeFalse();
        (await context.Set<ClientProperty>().AnyAsync(cancellationToken)).Should().BeFalse();
    }

    private static DynamicClientManagementStore CreateSubject(IConfigurationDbContext context)
    {
        return new DynamicClientManagementStore(context,  Mock.Of<ITelemetryService>(), NullLogger<DynamicClientManagementStore>.Instance);

    }

    private static Mock<IConfigurationDbContext> CreateContext(DbSet<ClientEntity> clients)
    {
        var context = new Mock<IConfigurationDbContext>();
        context.SetupGet(x => x.Clients).Returns(clients);
        context.Setup(x => x.SaveChangesAsync()).ReturnsAsync(1);

        return context;
    }

    private static Mock<DbSet<ClientEntity>> CreateClientSet(IList<ClientEntity> clients)
    {
        var queryable = clients.AsQueryable();
        var clientSet = new Mock<DbSet<ClientEntity>>();

        clientSet.As<IQueryable<ClientEntity>>().Setup(x => x.Provider).Returns(queryable.Provider);
        clientSet.As<IQueryable<ClientEntity>>().Setup(x => x.Expression).Returns(queryable.Expression);
        clientSet.As<IQueryable<ClientEntity>>().Setup(x => x.ElementType).Returns(queryable.ElementType);
        clientSet.As<IQueryable<ClientEntity>>().Setup(x => x.GetEnumerator()).Returns(() => queryable.GetEnumerator());

        clientSet.Setup(x => x.Add(It.IsAny<ClientEntity>()))
            .Callback<ClientEntity>(entity => clients.Add(entity));

        return clientSet;
    }
}

