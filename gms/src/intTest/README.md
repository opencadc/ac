# gms integration test configuration

The tests in this directory call a running `gms` service and the Access Control user service it depends on. Local resource identifiers use the `ivo://opencadc.org` authority:

- `ivo://opencadc.org/gms` — this Group Management service (`ConfigUsers.GMS_SERVICE_ID`)
- `ivo://opencadc.org/ac` — the Access Control user service (`ConfigUsers.AC_SERVICE_ID`)

## catalina.properties

`gms` resolves callers through the Access Control internal identity manager which resolves identities directly from LDAP and does not require additional configuration that other identity managers do:

```
ca.nrc.cadc.auth.IdentityManager=ca.nrc.cadc.ac.server.IdentityManagerImpl
```

## gms.properties

```
org.opencadc.gms.resourceID = ivo://opencadc.org/gms

## integration testing
ALLOW-TEST- = cadcauthtest1
```

`ALLOW-TEST-` is a reserved group-name prefix. `GroupNamePrefixIntTest` creates groups named `ALLOW-TEST-<uuid>` and expects `cadcauthtest1` (the group-owner user in `resources/int-test-users.ldif`) to be allowed to create them.

## cadc-registry.properties

Point the GMS standards at `ivo://opencadc.org/gms` and the UMS standards at `ivo://opencadc.org/ac`:

```
ivo://ivoa.net/std/GMS#groups-0.1 = ivo://opencadc.org/gms
ivo://ivoa.net/std/GMS#search-0.1 = ivo://opencadc.org/gms
ivo://ivoa.net/std/GMS#search-1.0 = ivo://opencadc.org/gms
http://www.opencadc.org/std/posix#group-mapping-0.1 = ivo://opencadc.org/gms

ivo://ivoa.net/std/UMS#users-0.1 = ivo://opencadc.org/ac
ivo://ivoa.net/std/UMS#reqs-0.1 = ivo://opencadc.org/ac
ivo://ivoa.net/std/UMS#login-0.1 = ivo://opencadc.org/ac
ivo://ivoa.net/std/UMS#modpass-0.1 = ivo://opencadc.org/ac
ivo://ivoa.net/std/UMS#resetpass-0.1 = ivo://opencadc.org/ac
ivo://ivoa.net/std/UMS#whoami-0.1 = ivo://opencadc.org/ac
```
