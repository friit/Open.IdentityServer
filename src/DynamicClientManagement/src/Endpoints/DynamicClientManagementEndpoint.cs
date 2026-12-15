// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Open.IdentityServer.DynamicClientManagement.Exceptions;
using Open.IdentityServer.DynamicClientManagement.Generators;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Parser;
using Open.IdentityServer.DynamicClientManagement.Services;

namespace Open.IdentityServer.DynamicClientManagement.Endpoints;

/// <summary>
/// Processes dynamic client registration requests.
/// </summary>
public class DynamicClientManagementEndpoint
{
    private readonly IDynamicClientManagementRequestParser _registrationRequestParser;
    private readonly IDynamicClientManagementService _service;
    private readonly IDynamicClientManagementResponseGenerator _responseGenerator;

    private readonly ILogger<DynamicClientManagementEndpoint> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="DynamicClientManagementEndpoint"/> class.
    /// </summary>
    /// <param name="registrationRequestParser">Parses incoming registration requests.</param>
    /// <param name="service">Manages client registrations.</param>
    /// <param name="responseGenerator">Creates the registration response payload.</param>
    /// <param name="logger">The logger used to write diagnostic messages.</param>
    public DynamicClientManagementEndpoint(
        IDynamicClientManagementRequestParser registrationRequestParser,
        IDynamicClientManagementService service,
        IDynamicClientManagementResponseGenerator responseGenerator,
        ILogger<DynamicClientManagementEndpoint> logger)
    {
        _registrationRequestParser = registrationRequestParser;
        _service = service;
        _responseGenerator = responseGenerator;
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
        if (string.IsNullOrWhiteSpace(request.DCMToken))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.Headers.WWWAuthenticate = "Bearer";
            SetNoCacheHeaders(context.Response);
            return;
        }

        var httpRequest = context.Request;
        var registrationClientUri = UriHelper.BuildAbsolute(
            httpRequest.Scheme, httpRequest.Host, httpRequest.PathBase, httpRequest.Path);

        var response = await _service.ReadAsync(clientId, request.DCMToken, context.RequestAborted);
        if (response is null)
        {
            await WriteInvalidTokenResultAsync(context);
            return;
        }

        await WriteOkResultAsync(context, response with { RegistrationClientUri = registrationClientUri });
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
            var request = await _registrationRequestParser.ParseDeleteRequestAsync(context, clientId, cancellationToken);
            if (string.IsNullOrWhiteSpace(request.DCMToken))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                context.Response.Headers.WWWAuthenticate = "Bearer";
                SetNoCacheHeaders(context.Response);
                return;
            }

            if (!await _service.DeleteAsync(request.ClientId, request.DCMToken, cancellationToken))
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
        SetNoCacheHeaders(context.Response);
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

            var result = await _service.RegisterAsync(parseResult, context.RequestAborted);
            var response = await _responseGenerator.GenerateRegisterResponseAsync(result, context.RequestAborted);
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
    protected Task WriteCreatedResultAsync(HttpContext context, ClientRegistrationResponseDTO clientResponseDto)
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
        SetNoCacheHeaders(context.Response);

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
        SetNoCacheHeaders(context.Response);

        await context.Response.WriteAsJsonAsync(new
        {
            error,
            error_description = errorDescription
        });
    }

    /// <summary>
    /// Writes a 401 Unauthorized response with an <c>invalid_token</c> bearer challenge.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    protected Task WriteInvalidTokenResultAsync(HttpContext context)
    {
        context.Response.Headers.WWWAuthenticate = $"Bearer error=\"{Constants.RegisterErrors.InvalidToken}\"";
        return WriteErrorResultAsync(context, Constants.RegisterErrors.InvalidToken, null, HttpStatusCode.Unauthorized);
    }

    private static void SetNoCacheHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.Pragma = "no-cache";
    }
}

