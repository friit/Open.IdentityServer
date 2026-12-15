// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Represents a Dynamic Client Management validation failure.
/// </summary>
/// <param name="Error">The protocol error code.</param>
/// <param name="ErrorDescription">The optional human-readable description of the failure.</param>
public abstract record ValidationError(string Error, string? ErrorDescription = null)
{
    /// <summary>Formats the error code and any description as a single message.</summary>
    /// <returns>The error code followed by its description, when available.</returns>
    public string ToMessage() => ErrorDescription is null ? Error : $"{Error}: {ErrorDescription}";
}
