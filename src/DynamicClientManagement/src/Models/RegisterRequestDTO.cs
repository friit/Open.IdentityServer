// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.Storage.Models;

namespace Open.IdentityServer.DynamicClientManagement.Models;

/// <summary>The client metadata submitted for dynamic registration.</summary>
public record RegisterRequestDTO : ClientMetadataDocument;

