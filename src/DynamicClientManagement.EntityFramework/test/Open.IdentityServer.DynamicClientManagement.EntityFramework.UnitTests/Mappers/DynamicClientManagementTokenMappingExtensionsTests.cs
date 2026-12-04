// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using AwesomeAssertions;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Mappers;
using Open.IdentityServer.DynamicClientManagement.Models;
using TokenEntity = Open.IdentityServer.DynamicClientManagement.EntityFramework.Entities.DynamicClientManagementToken;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.UnitTests.Mappers;

public class DynamicClientManagementTokenMappingExtensionsTests
{
    [Fact]
    public void token_model_should_round_trip_through_entity()
    {
        var token = new DynamicClientManagementToken
        {
            ClientId = "client",
            TokenHash = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            CreatedAt = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(2)).AddTicks(123),
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(1),
            RevokedAt = DateTimeOffset.UtcNow,
            LastUsedAt = DateTimeOffset.UtcNow.AddMinutes(-1)
        };

        var entity = token.ToEntity();
        entity.TokenHash.Should().Equal(Convert.FromBase64String(token.TokenHash));
        entity.ToModel().Should().BeEquivalentTo(token);
    }

    [Fact]
    public void entity_should_map_nullable_timestamps()
    {
        var entity = new TokenEntity
        {
            Id = Guid.NewGuid(),
            ClientId = "client",
            TokenHash = RandomNumberGenerator.GetBytes(32),
            CreatedAtUtcTicks = DateTimeOffset.UtcNow.UtcTicks
        };

        var model = entity.ToModel();

        model.Id.Should().Be(entity.Id);
        model.TokenHash.Should().Be(Convert.ToBase64String(entity.TokenHash));
        model.CreatedAt.UtcTicks.Should().Be(entity.CreatedAtUtcTicks);
        model.ExpiresAt.Should().BeNull();
        model.RevokedAt.Should().BeNull();
        model.LastUsedAt.Should().BeNull();
    }
}
