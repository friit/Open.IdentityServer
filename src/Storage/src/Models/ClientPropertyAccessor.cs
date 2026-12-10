// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;

#nullable enable
namespace Open.IdentityServer.Models;

/// <summary>
/// Provides a strongly typed abstraction onto a set of known extension properties associated with the client
/// these properties typically do not provide any functional behaviour.
/// </summary>
/// <param name="client">The client that holds the properties</param>
public readonly struct ClientPropertyAccessor(Client client)
{
    private static readonly string SoftwareStatemementPropertyPrefix = "software_statement:";
    private static readonly string DynamicClientPropertyPrefix = "dynamic_client:";
    private static readonly string PolicyUriProperty = DynamicClientPropertyPrefix + "policy_uri";
    private static readonly string SoftwareIdProperty = SoftwareStatemementPropertyPrefix + "software_id";
    private static readonly string SoftwareVersionProperty = SoftwareStatemementPropertyPrefix + "software_version";
    private static readonly string TermsOfServiceProperty = DynamicClientPropertyPrefix + "terms_of_service";
    private static readonly string ContactsProperty = DynamicClientPropertyPrefix + "contacts";
    private static readonly string ClientIdIssuedAtProperty = DynamicClientPropertyPrefix + "client_id_issued_at";
    private static readonly string TokenEndpointAuthMethodProperty = DynamicClientPropertyPrefix + "token_endpoint_auth_method";
    private static readonly string AdditionalMetadataPropertyPrefix = DynamicClientPropertyPrefix + "metadata:";
    
    /// <summary>
    /// The Policy Uri
    /// </summary>
    public string PolicyUri
    {
        get => GetStringPropertyOrEmpty(PolicyUriProperty);
        set => client.Properties[PolicyUriProperty] = value;
    }
    
    /// <summary>
    /// The Identifier of the software
    /// </summary>
    public string SoftwareId
    {
        get => GetStringPropertyOrEmpty(SoftwareIdProperty);
        set => client.Properties[SoftwareIdProperty] = value;
    }
    
    /// <summary>
    /// The version of the software
    /// </summary>
    public string SoftwareVersion
    {
        get => GetStringPropertyOrEmpty(SoftwareVersionProperty);
        set => client.Properties[SoftwareVersionProperty] = value;
    }
    
    /// <summary>
    /// The terms of service
    /// </summary>
    public string TermsOfService
    {
        get => GetStringPropertyOrEmpty(TermsOfServiceProperty);
        set => client.Properties[TermsOfServiceProperty] = value;
    }

    /// <summary>
    /// Email addresses of whom to contact regarding this client
    /// </summary>
    public string[] Contacts
    {
        get
        {
            if (!client.Properties.TryGetValue(ContactsProperty, out var contactsAsJsonArray) || String.IsNullOrEmpty(contactsAsJsonArray))
            {
                return [];
            }

            return  JsonSerializer.Deserialize<string[]>(contactsAsJsonArray) ?? [];
        }

        set => client.Properties[ContactsProperty] = JsonSerializer.Serialize(value);
    }

    /// <summary>
    /// The time at which dynamic client registration issued the client identifier, if recorded.
    /// </summary>
    public DateTimeOffset? ClientIdIssuedAt
    {
        get => DateTimeOffset.TryParseExact(GetStringPropertyOrEmpty(ClientIdIssuedAtProperty), "O",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out var issuedAt) ? issuedAt : null;
        set
        {
            if (value is { } issuedAt)
            {
                client.Properties[ClientIdIssuedAtProperty] = issuedAt.ToString("O", CultureInfo.InvariantCulture);
            }
            else
            {
                client.Properties.Remove(ClientIdIssuedAtProperty);
            }
        }
    }

    /// <summary>The registered authentication method for the client's token endpoint requests.</summary>
    public string TokenEndpointAuthMethod
    {
        get => GetStringPropertyOrEmpty(TokenEndpointAuthMethodProperty);
        set => client.Properties[TokenEndpointAuthMethodProperty] = value;
    }

    /// <summary>
    /// Sets additional metadata not defined in the base schema
    /// </summary>
    /// <param name="key">name of the item</param>
    /// <param name="value">value of the item</param>
    public void SetAdditionalMetadata(string key, string value)
    {
        client.Properties[AdditionalMetadataPropertyPrefix + key] = value;
    }
    
    /// <summary>
    /// Gets all additional metadata not defined in the base schema
    /// </summary>
    /// <returns>all additional metadata</returns>
    public IEnumerable<(string Name, string Value)> GetAdditionalMetadata() =>
        client.Properties
            .Where(property => property.Key.StartsWith(AdditionalMetadataPropertyPrefix, StringComparison.Ordinal))
            .Select(property => (property.Key[AdditionalMetadataPropertyPrefix.Length..], property.Value));


    /// <summary>
    /// Gets an additional piece of metadata
    /// </summary>
    /// <param name="key">name of the item</param>
    /// <returns>value associated with the key, empty string if no value</returns>
    public string GetAdditionalMetadata(string key) => GetStringPropertyOrEmpty(AdditionalMetadataPropertyPrefix + key);
   
    private string GetStringPropertyOrEmpty(string propertyName)
    {
        if (!client.Properties.TryGetValue(propertyName, out var value) || value == null)
        {
            return String.Empty;
        }

        return value;
    }
}
