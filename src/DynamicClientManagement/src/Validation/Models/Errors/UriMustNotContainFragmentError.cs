// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the supplied URI contains a fragment where fragments are disallowed.
/// </summary>
/// <param name="UriName">The name of the metadata field.</param>
/// <param name="Uri">The supplied URI value.</param>
public sealed record UriMustNotContainFragmentError(string UriName, string Uri)
    : ClientMetadataValidationError($"{UriName} '{Uri}' must not contain a fragment.");
