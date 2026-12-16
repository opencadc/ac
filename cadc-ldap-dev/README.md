# base cadc-ldap-dev image
 
published image: `images.opencadc.org/dev-only/cadc-ldap-dev:{version}`

## expected deployment
This ldap instance is designed for development support of the access control service 
and has a very low level of security. It is based on the `389ds/dirsrv` image (https://hub.docker.com/r/389ds/dirsrv)
and has the `memberOf` plugin turned on.

## accounts 
On startup, the following accounts are available:
```
Directory Manager                               : pw-dm
uid=webproxy,ou=SpecialUsers,dc=canfar,dc=net   : value of DS_PROXY_PASSWORD
```
`DS_PROXY_PASSWORD` should match `proxyPassword` in the services' `ac-ldap-config.properties`.
It is applied on every startup.

## Structure
On startup the `dc=canfar,dc=net` backend and the base tree in `src/ldif/cadc-init.ldif`
(`ou=ds` with `Users`, `UserRequests`, `Groups`, `AdminGroups`, and `ou=SpecialUsers` with `webproxy`)
are created if they do not already exist. No users or groups are provided.

## building it 
```
docker build -t cadc-ldap-dev -f Dockerfile .
```

## checking it
```
docker run --rm -it cadc-ldap-dev:latest /bin/bash
```

## running it
```
docker run -d --rm --name cadc-ldap-dev cadc-ldap-dev:latest
```

This runs a default container accessible through port 3389. To make data persistent, mount the `/data` directory
of the container to the persistent location. Startup is idempotent, so the same image works with an empty `/data`
or one that already holds an instance. To test the access, run command:

```
ldapsearch -h ldaps://0.0.0.0 -p 3389 -D "cn=Directory Manager" -w 'pw-dm' -b "" ""
```:


