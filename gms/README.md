# Groups Management Service (gms)

The ***gms*** service provides RESTful web service interface for group management operations. It handles creation, modification, deletion, and querying of user groups, as well as managing group memberships and permissions.

This service works with a user service that provides user identity information. TBD

## deployment
The `gms` war file can be renamed at deployment time in order to support an alternate service name, including
introducing additional path elements.
See <a href="https://github.com/opencadc/docker-base/tree/master/cadc-tomcat">cadc-tomcat</a> (war-rename.conf).

## configuration
The following runtime configuration must be made available via the `/config` directory.

### catalina.properties
This file contains java system properties to configure the tomcat server and some of the java libraries
used in the service.

See <a href="https://github.com/opencadc/docker-base/tree/master/cadc-tomcat">cadc-tomcat</a> for
system properties related to the deployment environment.

See <a href="https://github.com/opencadc/core/tree/master/cadc-util">cadc-util</a> for common system properties.

### cadc-registry.properties

See <a href="https://github.com/opencadc/reg/tree/master/cadc-registry">cadc-registry</a>.

### ac-ldap-config.properties

See <a href="https://github.com/opencadc/ac/tree/master/cadc-access-control-server">cadc-access-control-server</a>.

### RsaSignaturePub.key

The public key of the user service that signs SSO tokens. Bearer tokens are validated with it, so it must be the key matching that service's `RsaSignaturePriv.key`.

### gms.properties
Service settings use the `org.opencadc.gms` prefix. Any other key is a reserved group-name prefix. The longest matching prefix wins, and the match is case-insensitive.

- `org.opencadc.gms.resourceID` — required IVOA resource identifier of this service.
- `org.opencadc.gms.readUser` — optional, repeatable X.500 distinguished name. These callers can read any group.

A reserved prefix value is one of:

- empty — the prefix is reserved and nobody can create a group with that name
- `<username>` — that user can create groups with the prefix
- `<username> <groupURI>` — that user, or a member of the group, can create groups with the prefix; the group is also a group administrator

A value with any further tokens is a configuration error and is rejected when the prefix is read. For example, `PROJ- = cadcops ivo://opencadc.org/gms?proj-admins extra` fails. It is not read as a username plus a group URI.

## API Overview

The GMS service provides the following operations:

### Group Management
- **List all groups** - GET /groups
- **Create group** - PUT /groups
- **Get group** - GET /groups/{groupID}
- **Delete group** - DELETE /groups/{groupID}
- **Modify group** - POST /groups/{groupID}
- **Add/Remove user member** - PUT/DELETE /groups/{groupID}/userMembers/{userID}?idType={idType}
- **Add/Remove group member** - PUT/DELETE /groups/{groupID}/groupMembers/{memberGroupID}

`idType` is one of `HTTP` (default, the username), `X500` (the distinguished name) or `CADC` (the numeric user ID
in UUID form). The service only receives query parameters on a PUT
when the request is sent with `Content-Type: application/x-www-form-urlencoded`. With any other content type,
`idType` is ignored and `{userID}` is looked up as a username. Example:
```
curl -E cert.pem -X PUT -H "Content-Type: application/x-www-form-urlencoded" --data-binary "" \
  "https://example.net/gms/groups/{groupID}/userMembers/{URL-encoded DN}?idType=X500"
```

### Group Searching
- **Search by role** - GET /search?id={userID}&idType={idType}&role={role}
- **Search specific membership** - GET /search?id={userID}&idType={idType}&role={role}&groupID={groupID}

### Authentication Methods
The service supports multiple authentication methods:
- **Client certificates** (CC) over HTTPS - `/groups/*` endpoints
- **Anonymous** (AN) access for listing operations

## Group Structure

Groups have the following key components:
- **Owner** - Can modify administrator/member lists and delete the group
- **Administrators** - Can modify administrator and member lists
- **Members** - Are granted access to resources the group is associated with

Both users and other groups can be members or administrators of a group.

## building it
```
gradle clean build
docker build -t gms -f Dockerfile .
```

## running it
```
docker run --rm --user tomcat:tomcat --volume=/path/to/external/config:/config:ro --name gms gms:latest
```

## testing it

### Unit tests
```
gradle clean test
```

### Integration tests
```
gradle clean intTest
```

Against a local LDAP, also pass the LDAP URL so the test users and groups are created if missing:

```
gradle intTest -DldapURL=ldap://localhost:3389
```

`src/intTest/docker-compose.yml` and `src/intTest/k3d.yaml` are starting points for a local stack. They require a `conf` directory with subdirectories for `ac`, `gms`, `reg`, and `haproxy`. See `src/intTest/README.md`.

For local testing against a running instance:
```
~/bin/int-test-localhost.sh
```

## API Documentation

For detailed API specifications including request/response formats, authentication requirements, and error codes, see the OpenAPI specification or the service capabilities endpoint at `/capabilities`.
