// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Microsoft.EntityFrameworkCore;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Entities;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.DbContexts;

public class DynamicClientManagementTokenDbContext : DbContext
{
    public DynamicClientManagementTokenDbContext(DbContextOptions<DynamicClientManagementTokenDbContext> options)
        : base(options)
    {
    }

    public DbSet<DynamicClientManagementToken> Tokens => Set<DynamicClientManagementToken>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<DynamicClientManagementToken>(token =>
        {
            token.ToTable("DynamicClientManagementTokens");
            token.HasKey(x => x.Id);
            token.Property(x => x.Id).ValueGeneratedNever();
            token.Property(x => x.ClientId).HasMaxLength(200).IsRequired();
            token.Property(x => x.TokenHash).HasMaxLength(32).IsRequired();
            token.Property(x => x.ExpiresAtUtcTicks).IsConcurrencyToken();
            token.Property(x => x.RevokedAtUtcTicks).IsConcurrencyToken();
            token.HasIndex(x => x.TokenHash).IsUnique();
            token.HasIndex(x => x.ClientId);
        });
    }
}
