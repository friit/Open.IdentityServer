// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the request supplies no <c>redirect_uris</c> for a grant type that requires a redirect URI.
/// </summary>
public sealed record RedirectUrisRequiredError()
    : ClientMetadataValidationError("redirect_uris must be provided.");
