// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Parser.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;

namespace Open.IdentityServer.DynamicClientManagement.Services;

public interface IDynamicClientManagementService
{
    /// <summary>
    /// Validates the parsed registration metadata and any software statement before creating a client.
    /// </summary>
    Task<DynamicClientManagementClientResult> RegisterAsync(RegistrationRequestParseResult request, CancellationToken cancellationToken = default);

    /// <summary>
    /// Authenticates the registration access token and reads the client metadata.
    /// On success, the response includes the current or newly rotated registration access token.
    /// </summary>
    /// <returns>The client metadata, or <see langword="null"/> if access was denied or the registration is missing.</returns>
    Task<ClientReadResponseDTO?> ReadAsync(string clientId, string registrationAccessToken, CancellationToken cancellationToken = default);

    /// <summary>
    /// Authenticates the registration access token before deleting a client.
    /// After deletion, attempts to revoke the client's tokens and remove its persisted grants.
    /// Returns false if authorization fails or the registration is missing. If the token is valid and the
    /// registration is missing, attempts to revoke the supplied token.
    /// </summary>
    Task<bool> DeleteAsync(string clientId, string registrationAccessToken, CancellationToken cancellationToken = default);
}
