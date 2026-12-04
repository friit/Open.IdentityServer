// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.Options;

/// <summary>Options for removing expired and revoked registration tokens.</summary>
public class DynamicClientManagementTokenCleanupOptions
{
    /// <summary>Whether automatic cleanup is enabled. Defaults to false.</summary>
    public bool EnableTokenCleanup { get; set; }

    /// <summary>The cleanup interval in seconds. Defaults to 3600.</summary>
    public int TokenCleanupInterval { get; set; } = 3600;

    /// <summary>The maximum number of records removed per batch. Defaults to 100.</summary>
    public int TokenCleanupBatchSize { get; set; } = 100;

    /// <summary>Whether to add a random delay of up to one interval before the first run. Defaults to true.</summary>
    public bool FuzzTokenCleanupStart { get; set; } = true;
}
