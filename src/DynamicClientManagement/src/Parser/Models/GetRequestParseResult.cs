namespace Open.IdentityServer.DynamicClientManagement.Parser.Models;

public sealed class GetRequestParseResult
{
    /// <summary>
    /// Gets the client ID extracted from the request.
    /// </summary>
    public required string ClientId { get; init; }

    /// <summary>
    /// The Dynamic Client Management bearer token from the <c>Authorization</c> header, if present.
    /// </summary>
    public string? DCMToken { get; init; }
}

