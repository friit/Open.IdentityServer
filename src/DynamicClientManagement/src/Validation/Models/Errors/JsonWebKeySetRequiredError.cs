namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that <c>private_key_jwt</c> authentication was requested without an inline <c>jwks</c>.
/// </summary>
public record JsonWebKeySetRequiredError() 
    : ClientMetadataValidationError("jwks must be provided when token endpoint auth method is private_key_jwt")
{
    
}