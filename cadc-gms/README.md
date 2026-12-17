# cadc-gms

## IVOA Group Membership Service

This library provides a client class that supports calls to an IVOA GMS service.

## OIDC Token Support

This library provides an implementation of `ca.nrc.cadc.auth.IdentityManager` for use with
a user/group service that implements OpenID Connect (OIDC). The provided IdentityManager is
configured in services as

```
ca.nrc.cadc.auth.IdentityManager=org.opencadc.auth.StandardIdentityManager
```

The goal is for this IdentityManager implementation to support integration with
non-IVOA standard authentication services. The current implementation is a simple
prototype that is known to work with an Indigo IAM OIDC issuer.

See <a href="https://github.com/opencadc/reg/tree/master/cadc-registry">cadc-registry</a>
for information about configuring an OpenID issuer. In addition, if a service also configures
a "trusted" GMS service in the cadc-registry config file, for example:

```
ivo://ivoa.net/std/GMS#search-1.0 = {my GSM service}
```

then the StandardIdentityManager will ensure that valid access tokens are tagged so they will
be used in calls to that GMS service.

## OAuth2 client credentials

`org.opencadc.auth.ClientCredentialsClient` represents a **registered OAuth2/OIDC client**
(`client_id` and `client_secret`) that obtains access tokens from a configured issuer using the
client credentials grant. It is separate from the package-private `OIDCClient`, which only
loads issuer discovery metadata for inbound token validation (`StandardIdentityManager`).

Construction (audience and target API domains are fixed for the lifetime of the client):

```java
ClientCredentialsClient client = new ClientCredentialsClient(
        clientId,
        clientSecret,
        URI.create("https://issuer.example/"),
        "https://api.example/resource",   // audience sent to the token endpoint
        List.of("api.example"));          // domains for ca.nrc.cadc.auth.AuthorizationToken

AuthorizationToken token = client.getToken();
```

The client discovers `token_endpoint` via `/.well-known/openid-configuration` (disk-cached
metadata through `OIDCClient` / `OIDCDiscovery`), POSTs `grant_type=client_credentials` with
`client_secret_post`, and caches the access token **in memory** until `expires_in` minus a
60-second skew. Call `invalidateToken()` after a downstream `401` before retrying once.

Attach the token to a `Subject` or set the HTTP `Authorization` header using
`token.getType()` and `token.getCredentials()` as elsewhere in OpenCADC.
