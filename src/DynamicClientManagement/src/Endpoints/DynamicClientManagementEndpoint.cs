// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Exceptions;
using Open.IdentityServer.DynamicClientManagement.Generators;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Parser;
using Open.IdentityServer.DynamicClientManagement.Services;
using Open.IdentityServer.DynamicClientManagement.Services.Default;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.DynamicClientManagement.Validation;

namespace Open.IdentityServer.DynamicClientManagement.Endpoints;

/// <summary>
/// Processes dynamic client registration requests.
/// </summary>
public class DynamicClientManagementEndpoint
{
    private readonly IDynamicClientManagementStore _clientStore;
    private readonly IDynamicClientManagementRequestParser _registrationRequestParser;
    private readonly IDynamicClientManagementValidator _validator;
    private readonly IDynamicClientManagementService _service;
    private readonly IDynamicClientManagementResponseGenerator _responseGenerator;
    private readonly IDynamicClientManagementTokenStore _tokenStore;
    private readonly IOptions<DynamicClientManagementOptions> _options;
    private readonly IRegistrationAccessTokenFactory _tokenFactory;

    private readonly ILogger<DynamicClientManagementEndpoint> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="DynamicClientManagementEndpoint"/> class.
    /// </summary>
    /// <param name="registrationRequestParser">Parses incoming registration requests.</param>
    /// <param name="validator">Validates parsed registration requests.</param>
    /// <param name="service">Performs client registration.</param>
    /// <param name="responseGenerator">Creates the registration response payload.</param>
    /// <param name="clientStore">Looks up stored clients.</param>
    /// <param name="tokenStore">Stores registration access tokens.</param>
    /// <param name="logger">The logger used to write diagnostic messages.</param>
    public DynamicClientManagementEndpoint(
        IDynamicClientManagementRequestParser registrationRequestParser,
        IDynamicClientManagementValidator validator,
        IDynamicClientManagementService service,
        IDynamicClientManagementResponseGenerator responseGenerator,
        IDynamicClientManagementStore clientStore,
        IDynamicClientManagementTokenStore tokenStore,
        ILogger<DynamicClientManagementEndpoint> logger)
        : this(registrationRequestParser, validator, service, responseGenerator, clientStore, tokenStore, logger,
            Options.Create(new DynamicClientManagementOptions()), null)
    {
    }

    /// <summary>Initializes the endpoint with the host's registration access token policy.</summary>
    public DynamicClientManagementEndpoint(
        IDynamicClientManagementRequestParser registrationRequestParser,
        IDynamicClientManagementValidator validator,
        IDynamicClientManagementService service,
        IDynamicClientManagementResponseGenerator responseGenerator,
        IDynamicClientManagementStore clientStore,
        IDynamicClientManagementTokenStore tokenStore,
        ILogger<DynamicClientManagementEndpoint> logger,
        IOptions<DynamicClientManagementOptions> options,
        IRegistrationAccessTokenFactory? tokenFactory)
    {
        _registrationRequestParser = registrationRequestParser;
        _service = service;
        _clientStore = clientStore;
        _responseGenerator = responseGenerator;
        _tokenStore = tokenStore;
        _options = options;
        _tokenFactory = tokenFactory ?? new DefaultRegistrationAccessTokenFactory(options);

        _validator = validator;
        _logger = logger;
    }

    public async Task ProcessGetAsync(HttpContext context, string clientId)
    {
        _logger.LogDebug("Start Dynamic Client GET Management request");
        
        if(!HttpMethods.IsGet(context.Request.Method))
        {
            _logger.LogWarning("Invalid HTTP method for register endpoint: {method}", context.Request.Method);

            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            context.Response.Headers.Allow = HttpMethods.Get;
            return;
        }

        if (!context.Request.IsHttps)
        {
            await WriteErrorResultAsync(context, Constants.RegisterErrors.InvalidRequest,
                "Dynamic client registration lookup requires HTTPS.");
            return;
        }

        
        if(string.IsNullOrWhiteSpace(clientId))
        {
            _logger.LogWarning("Missing client id for register endpoint");

            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        
        var request = await _registrationRequestParser.ParseGetRequestAsync(context, clientId, context.RequestAborted);
        if (string.IsNullOrWhiteSpace(request.Token))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.Headers.WWWAuthenticate = "Bearer";
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.Pragma = "no-cache";
            return;
        }

        if (!await _validator.ValidateTokenAsync(clientId, request.Token, context.RequestAborted))
        {
            await WriteInvalidTokenResultAsync(context);
            return;
        }

        var foundClient = await _clientStore.FindClientByIdAsync(clientId);
        if (foundClient is null)
        {
            var tokenHash = RegistrationAccessTokenHash.Compute(request.Token);
            if (tokenHash is not null)
            {
                try
                {
                    await _tokenStore.RevokeAsync(clientId, tokenHash, context.RequestAborted);
                }
                catch (Exception ex) when (!context.RequestAborted.IsCancellationRequested)
                {
                    _logger.LogWarning(ex, "Could not revoke a registration access token for a missing client");
                }
            }

            await WriteInvalidTokenResultAsync(context);
            return;
        }

        var response = await _responseGenerator.GenerateGetResponseAsync(foundClient, context.RequestAborted);
        var httpRequest = context.Request;
        response = response with
        {
            ClientSecret = null,
            AdditionalMetadata = response.AdditionalMetadata
                ?.Where(property => !property.Key.Equals("client_secret", StringComparison.OrdinalIgnoreCase))
                .ToDictionary(property => property.Key, property => property.Value, StringComparer.Ordinal),
            RegistrationClientUri = UriHelper.BuildAbsolute(
                httpRequest.Scheme, httpRequest.Host, httpRequest.PathBase, httpRequest.Path)
        };

        var responseToken = request.Token;
        if (_options.Value.RegistrationAccessTokenRotation is { EnableRotation: true, RotateAfter: { } rotateAfter })
        {
            var tokenHash = RegistrationAccessTokenHash.Compute(request.Token);
            if (tokenHash is null)
            {
                await WriteInvalidTokenResultAsync(context);
                return;
            }

            var current = await _tokenStore.FindAsync(clientId, tokenHash, context.RequestAborted);
            var now = DateTimeOffset.UtcNow;
            if (current is null || current.RevokedAt.HasValue || current.ExpiresAt <= now)
            {
                await WriteInvalidTokenResultAsync(context);
                return;
            }

            if (now - current.CreatedAt >= rotateAfter)
            {
                var (replacement, record) = _tokenFactory.Create(clientId);
                if (!await _tokenStore.ReplaceAsync(clientId, tokenHash, record, context.RequestAborted))
                {
                    await WriteInvalidTokenResultAsync(context);
                    return;
                }

                responseToken = replacement;
            }
        }

        await WriteOkResultAsync(context, response with { RegistrationAccessToken = responseToken });
    }

    private Task WriteInvalidTokenResultAsync(HttpContext context)
    {
        context.Response.Headers.WWWAuthenticate = $"Bearer error=\"{Constants.RegisterErrors.InvalidToken}\"";
        return WriteErrorResultAsync(context, Constants.RegisterErrors.InvalidToken, null, HttpStatusCode.Unauthorized);
    }

    /// <summary>Deletes a registration authenticated by its registration access token.</summary>
    public async Task ProcessDeleteAsync(HttpContext context, string clientId)
    {
        if (!HttpMethods.IsDelete(context.Request.Method))
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            context.Response.Headers.Allow = HttpMethods.Delete;
            return;
        }

        if (!context.Request.IsHttps)
        {
            await WriteErrorResultAsync(context, Constants.RegisterErrors.InvalidRequest,
                "Dynamic client deletion requires HTTPS.");
            return;
        }

        if (string.IsNullOrWhiteSpace(clientId))
        {
            await WriteErrorResultAsync(context, Constants.RegisterErrors.InvalidRequest, "A client identifier is required.");
            return;
        }

        var cancellationToken = context.RequestAborted;
        try
        {
            var token = await _registrationRequestParser.ParseDeleteRequestAsync(context, clientId, cancellationToken);
            if (string.IsNullOrWhiteSpace(token))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                context.Response.Headers.WWWAuthenticate = "Bearer";
                context.Response.Headers.CacheControl = "no-store";
                context.Response.Headers.Pragma = "no-cache";
                return;
            }

            if (!await _validator.ValidateTokenAsync(clientId, token, cancellationToken))
            {
                await WriteInvalidTokenResultAsync(context);
                return;
            }

            if (!await _service.DeleteAsync(clientId, token, cancellationToken))
            {
                await WriteInvalidTokenResultAsync(context);
                return;
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.LogError("Dynamic client deletion failed with {ExceptionType}.", exception.GetType().Name);
            await WriteErrorResultAsync(context, Constants.RegisterErrors.ServerError,
                "An error occurred processing the request.", HttpStatusCode.InternalServerError);
            return;
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
    }

    /// <summary>
    /// Processes a dynamic client registration request.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    public async Task ProcessRegistrationAsync(HttpContext context)
    {
        _logger.LogDebug("Start Dynamic Client POST Management request");

        if (!HttpMethods.IsPost(context.Request.Method))
        {
            _logger.LogWarning("Invalid HTTP method for register endpoint: {method}", context.Request.Method);

            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            context.Response.Headers.Allow = HttpMethods.Post;
            return;
        }

        if (!context.Request.IsHttps)
        {
            await WriteErrorResultAsync(
                context,
                Constants.RegisterErrors.InvalidRequest,
                "Dynamic client registration requires HTTPS.");
            return;
        }


        try
        {
            // Parse request
            var parseResult = await _registrationRequestParser.ParseRegisterRequestAsync(
                context.Request.Body,
                context.Request.ContentType,
                context.RequestAborted
            );

            // Validate request
            var validationResult = await _validator.ValidateRegisterRequestAsync(parseResult, context.RequestAborted);
            if (validationResult.IsError)
            {
                _logger.LogError("Invalid register request {errors}", string.Join(",\n ", validationResult.Errors.Select(error => error.ToMessage())));

                var validationError = validationResult.Errors[0];
                var errorDescription = string.Join(
                    ",\n ",
                    validationResult.Errors
                        .Select(error => error.ErrorDescription)
                        .Where(description => !string.IsNullOrWhiteSpace(description)));

                await WriteErrorResultAsync(
                    context,
                    validationError.Error,
                    string.IsNullOrWhiteSpace(errorDescription) ? null : errorDescription
                );

                return;
            }

            // Register client
            var result = await _service.RegisterAsync(validationResult.RequestDto, context.RequestAborted);

            // Generate response DTO
            var response = await _responseGenerator.GenerateRegisterResponseAsync(result with
            {
                AppliedSoftwareStatement = parseResult.SoftwareStatement?.RawData
            }, context.RequestAborted);


            // Write response
            await WriteCreatedResultAsync(context, response);

        }
        catch (DynamicClientManagementException dynamicClientManagementException)
        {
            _logger.LogWarning("Register request failed: {error}", dynamicClientManagementException.Error);

            await WriteErrorResultAsync(
                context,
                dynamicClientManagementException.Error,
                dynamicClientManagementException.ErrorDescription,
                dynamicClientManagementException.StatusCode
            );

            return;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected exception processing dynamic client management request");

            await WriteErrorResultAsync(
                context,
                Constants.RegisterErrors.ServerError,
                "An error occurred processing the request.",
                HttpStatusCode.InternalServerError
            );

            return;
        }
        finally
        {
            _logger.LogTrace("End registration request");
        }
    }

    /// <summary>
    /// Writes a successful registration response to the current HTTP response.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <param name="clientResponseDto">The response payload to return.</param>
    protected Task WriteCreatedResultAsync(HttpContext context, ClientResponseDTO clientResponseDto)
    {
        var hostOptions = context.RequestServices?.GetService<IOptions<Microsoft.AspNetCore.Http.Json.JsonOptions>>()
            ?.Value.SerializerOptions ?? JsonSerializerOptions.Web;

        var postOptions = new JsonSerializerOptions(hostOptions);
        if (postOptions.DefaultIgnoreCondition == JsonIgnoreCondition.Never)
        {
            postOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
        }

        return WriteJsonResultAsync(context, clientResponseDto, HttpStatusCode.Created, postOptions);
    }


    /// <summary>
    /// Writes a successful client management response to the current HTTP response.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <param name="clientResponseDto">The response payload to return.</param>
    protected Task WriteOkResultAsync(HttpContext context, ClientReadResponseDTO clientResponseDto) =>
        WriteJsonResultAsync(context, clientResponseDto, HttpStatusCode.OK);

    private async Task WriteJsonResultAsync<TResponse>(
        HttpContext context,
        TResponse response,
        HttpStatusCode statusCode,
        JsonSerializerOptions? options = null)

    {
        context.Response.StatusCode = (int)statusCode;

        context.Response.ContentType = "application/json";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";

        await context.Response.WriteAsJsonAsync(response, options);
    }


    /// <summary>
    /// Writes an error response to the current HTTP response.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <param name="error">The error code to return.</param>
    /// <param name="errorDescription">An optional error description.</param>
    /// <param name="statusCode">The HTTP status code to return.</param>
    protected async Task WriteErrorResultAsync(
        HttpContext context,
        string error,
        string? errorDescription,
        HttpStatusCode statusCode = HttpStatusCode.BadRequest)
    {
        context.Response.StatusCode = (int)statusCode;

        context.Response.ContentType = "application/json";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";

        await context.Response.WriteAsJsonAsync(new
        {
            error,
            error_description = errorDescription
        });
    }
}

