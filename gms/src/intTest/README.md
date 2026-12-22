# gms integration test configuration

The tests in this directory call a running `gms` service and the Access Control user service it depends on. Local resource identifiers use the `ivo://opencadc.org` authority:

- `ivo://opencadc.org/gms` — this Group Management service (`ConfigUsers.GMS_SERVICE_ID`)
- `ivo://opencadc.org/ac` — the Access Control user service (`ConfigUsers.AC_SERVICE_ID`)

## local stack

`docker-compose.yml` and `k3d.yaml` in this directory are starting points for a local stack with `cadc-ldap-dev`, `reg`, `ac`, `gms`, and `haproxy`. They do not include service configuration. Create a `conf` directory next to those files, with one subdirectory per service, and put the runtime files each container expects at `/config` in that subdirectory:

- `conf/ac`
- `conf/gms`
- `conf/reg`
- `conf/haproxy`

The sample files currently mount `config/` (`./config/...` in Compose, and a host path under `/config` in k3d). Point those mounts at `conf/` before starting the stack. The sections below describe the `gms` files; `ac`, `reg`, and `haproxy` need their own matching configuration, including LDAP connection settings, registry lookups, TLS certificates, and the HAProxy routes for `/ac/`, `/reg/`, and `/gms/`.

## local LDAP

Required resources are the same test certificates used by the `ac` integration tests (`ac-group-owner.pem`, `ac-group-member.pem`, `ac-registered-user.pem`, `ac-anon-user.pem`, `ac-priv-user.pem`).

Test users and groups (local/dev deployments): the entries in `src/intTest/resources/int-test-users.ldif` are added to LDAP if missing when the LDAP URL is provided, e.g.:

    gradle intTest -DldapURL=ldap://localhost:3389

Optional: `-DldapBindDN` (default: `cn=Directory Manager`) and `-DldapBindPassword` (default: cadc-ldap-dev Directory Manager password). The `ac` integration tests use the same property names.

The LDIF includes the personal group of the registered user (`cadcregtest1`). `GmsClientIntTest.testSearch` expects that group. When `ldapURL` is set, tests that create groups also purge those groups from LDAP afterwards.

`VosiCapabilitiesTest.testTokenAuth` logs in at `/ac/login` with the `~/.netrc` entry for the login host. For local LDAP that entry must match the `userPassword` of `cadcregtest1` in the LDIF:

```
machine localhost.cadc.dao.nrc.ca login cadcregtest1 password cadcregtest1-local-pw
```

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
