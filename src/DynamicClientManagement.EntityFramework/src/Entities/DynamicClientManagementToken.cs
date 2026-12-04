// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.Entities;

public sealed class DynamicClientManagementToken
{
    public Guid Id { get; set; }
    public required string ClientId { get; set; }
    public required byte[] TokenHash { get; set; }
    public long CreatedAtUtcTicks { get; set; }
    public long? ExpiresAtUtcTicks { get; set; }
    public long? RevokedAtUtcTicks { get; set; }
    public long? LastUsedAtUtcTicks { get; set; }
}
