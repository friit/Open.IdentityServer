// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.DbContexts;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.UnitTests.TokenCleanup;

public sealed class DynamicClientManagementTokenCleanupDatabaseFixture : IDisposable
{
    private static readonly string ConnectionString =
        $"Data Source=DynamicClientManagementCleanup-{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
    private readonly SqliteConnection _connection = new(ConnectionString);

    public static DbContextOptions<DynamicClientManagementTokenDbContext> SqliteOptions =>
        new DbContextOptionsBuilder<DynamicClientManagementTokenDbContext>()
            .UseSqlite(ConnectionString).Options;

    public DynamicClientManagementTokenCleanupDatabaseFixture()
    {
        _connection.Open();
        using var context = new DynamicClientManagementTokenDbContext(SqliteOptions);
        context.Database.EnsureCreated();
    }

    public void Dispose() => _connection.Dispose();
}
