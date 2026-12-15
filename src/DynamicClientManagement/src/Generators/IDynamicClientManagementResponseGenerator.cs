// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.Models;

namespace Open.IdentityServer.DynamicClientManagement.Generators;

/// <summary>
/// Creates response payloads for reading, creating, and updating dynamic client registrations.
/// </summary>
public interface IDynamicClientManagementResponseGenerator
{
    /// <summary>
    /// Creates a response containing the metadata for an existing client registration.
    /// </summary>
    /// <param name="client">The stored client whose registration is being read.</param>
    /// <param name="cancellationToken">A token that can cancel response generation.</param>
    /// <returns>The client registration read response.</returns>
    Task<ClientReadResponseDTO> GenerateGetResponseAsync(Client client, CancellationToken cancellationToken = default);

    /// <summary>
    /// Creates a response containing the registered client metadata and any newly issued credentials.
    /// </summary>
    /// <param name="registrationClientResult">The result of successfully registering the client.</param>
    /// <param name="cancellationToken">A token that can cancel response generation.</param>
    /// <returns>The client registration creation response.</returns>
    Task<ClientRegistrationResponseDTO> GenerateRegisterResponseAsync(DynamicClientManagementClientResult registrationClientResult, CancellationToken cancellationToken = default);

    /// <summary>
    /// Creates a response containing the metadata for an updated client registration.
    /// </summary>
    /// <param name="client">The client after its registration has been updated.</param>
    /// <param name="cancellationToken">A token that can cancel response generation.</param>
    /// <returns>The updated client registration response.</returns>
    Task<ClientReadResponseDTO> GenerateUpdateResponseAsync(Client client, CancellationToken cancellationToken = default);
}

