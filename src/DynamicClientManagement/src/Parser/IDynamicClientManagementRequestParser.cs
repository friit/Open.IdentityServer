// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Http;
using Open.IdentityServer.DynamicClientManagement.Parser.Models;

namespace Open.IdentityServer.DynamicClientManagement.Parser;

public interface IDynamicClientManagementRequestParser
{
    Task<GetRequestParseResult> ParseGetRequestAsync(HttpContext context, string client_id, CancellationToken cancellationToken);

    /// <summary>Reads the registration access token for a client deletion request.</summary>
    async Task<string?> ParseDeleteRequestAsync(HttpContext context, string clientId, CancellationToken cancellationToken)
    {
        var request = await ParseGetRequestAsync(context, clientId, cancellationToken);
        return request.Token;
    }

    Task<RegistrationRequestParseResult> ParseRegisterRequestAsync(Stream body, string? contentType, CancellationToken cancellationToken);
}

