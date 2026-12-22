/*
 ************************************************************************
 *******************  CANADIAN ASTRONOMY DATA CENTRE  *******************
 **************  CENTRE CANADIEN DE DONNÉES ASTRONOMIQUES  **************
 *
 *  (c) 2026.                            (c) 2026.
 *  Government of Canada                 Gouvernement du Canada
 *  National Research Council            Conseil national de recherches
 *  Ottawa, Canada, K1A 0R6              Ottawa, Canada, K1A 0R6
 *  All rights reserved                  Tous droits réservés
 *
 *  NRC disclaims any warranties,        Le CNRC dénie toute garantie
 *  expressed, implied, or               énoncée, implicite ou légale,
 *  statutory, of any kind with          de quelque nature que ce
 *  respect to the software,             soit, concernant le logiciel,
 *  including without limitation         y compris sans restriction
 *  any warranty of merchantability      toute garantie de valeur
 *  or fitness for a particular          marchande ou de pertinence
 *  purpose. NRC shall not be            pour un usage particulier.
 *  liable in any event for any          Le CNRC ne pourra en aucun cas
 *  damages, whether direct or           être tenu responsable de tout
 *  indirect, special or general,        dommage, direct ou indirect,
 *  consequential or incidental,         particulier ou général,
 *  arising from the use of the          accessoire ou fortuit, résultant
 *  software.  Neither the name          de l'utilisation du logiciel. Ni
 *  of the National Research             le nom du Conseil National de
 *  Council of Canada nor the            Recherches du Canada ni les noms
 *  names of its contributors may        de ses  participants ne peuvent
 *  be used to endorse or promote        être utilisés pour approuver ou
 *  products derived from this           promouvoir les produits dérivés
 *  software without specific prior      de ce logiciel sans autorisation
 *  written permission.                  préalable et particulière
 *                                       par écrit.
 *
 *  This file is part of the             Ce fichier fait partie du projet
 *  OpenCADC project.                    OpenCADC.
 *
 *  OpenCADC is free software:           OpenCADC est un logiciel libre ;
 *  you can redistribute it and/or       vous pouvez le redistribuer ou le
 *  modify it under the terms of         modifier suivant les termes de
 *  the GNU Affero General Public        la “GNU Affero General Public
 *  License as published by the          License” telle que publiée
 *  Free Software Foundation,            par la Free Software Foundation
 *  either version 3 of the              : soit la version 3 de cette
 *  License, or (at your option)         licence, soit (à votre gré)
 *  any later version.                   toute version ultérieure.
 *
 *  OpenCADC is distributed in the       OpenCADC est distribué
 *  hope that it will be useful,         dans l’espoir qu’il vous
 *  but WITHOUT ANY WARRANTY;            sera utile, mais SANS AUCUNE
 *  without even the implied             GARANTIE : sans même la garantie
 *  warranty of MERCHANTABILITY          implicite de COMMERCIALISABILITÉ
 *  or FITNESS FOR A PARTICULAR          ni d’ADÉQUATION À UN OBJECTIF
 *  PURPOSE.  See the GNU Affero         PARTICULIER. Consultez la Licence
 *  General Public License for           Générale Publique GNU Affero
 *  more details.                        pour plus de détails.
 *
 *  You should have received             Vous devriez avoir reçu une
 *  a copy of the GNU Affero             copie de la Licence Générale
 *  General Public License along         Publique GNU Affero avec
 *  with OpenCADC.  If not, see          OpenCADC ; si ce n’est
 *  <http://www.gnu.org/licenses/>.      pas le cas, consultez :
 *                                       <http://www.gnu.org/licenses/>.
 *
 *  $Revision: 4 $
 *
 ************************************************************************
 */

package org.opencadc.gms;

import ca.nrc.cadc.ac.Group;
import ca.nrc.cadc.ac.GroupAlreadyExistsException;
import ca.nrc.cadc.ac.GroupNotFoundException;
import ca.nrc.cadc.ac.UserNotFoundException;
import ca.nrc.cadc.ac.server.IdentityManagerImpl;
import ca.nrc.cadc.ac.server.ldap.ConnectionPools;
import ca.nrc.cadc.ac.server.ldap.LdapPersistence;
import ca.nrc.cadc.auth.AuthenticationUtil;
import ca.nrc.cadc.auth.HttpPrincipal;
import ca.nrc.cadc.net.TransientException;
import ca.nrc.cadc.reg.Standards;
import ca.nrc.cadc.reg.client.LocalAuthority;
import ca.nrc.cadc.util.Log4jInit;
import ca.nrc.cadc.util.PropertiesReader;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.AccessControlException;
import java.security.PrivilegedActionException;
import java.security.PrivilegedExceptionAction;
import java.util.HashMap;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.security.auth.Subject;
import javax.security.auth.x500.X500Principal;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.junit.BeforeClass;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Reserved group name prefix rules (src/test/resources/config/gms.properties). No LDAP: the
 * persistence layer finds an empty connection pool in JNDI and the LDAP calls are overridden.
 *
 * @author pdowler
 */
public class GroupPersistenceImplTest {
    private static final Logger log = Logger.getLogger(GroupPersistenceImplTest.class);

    private static final String ALLOWED_USER_PREFIX = "ALLOWED_USER-";
    private static final String ALLOWED_GROUP_PREFIX = "ALLOWED_USER_AND_GROUP-";

    private static HttpPrincipal allowedPrincipal;
    private static Subject allowedSubject;
    private static Group allowedGroup;
    private static Subject deniedSubject;
    private static URI gmsServiceURI;

    @BeforeClass
    public static void beforeClass() throws Exception {
        Log4jInit.setLevel("org.opencadc.gms", Level.INFO);
        Log4jInit.setLevel("ca.nrc.cadc.ac", Level.INFO);

        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, "build/resources/test/config");

        // LdapPersistence uses the pools bound in JNDI instead of connecting to LDAP
        System.setProperty(Context.INITIAL_CONTEXT_FACTORY, TestContextFactory.class.getName());
        LdapPersistence.POOL_CHECK_INTERVAL_MILLESCONDS = -1;
        new InitialContext().bind(ConnectionPools.class.getName(), new ConnectionPools(new HashMap<>(), null));

        allowedPrincipal = new HttpPrincipal("allowed-user");
        allowedSubject = new Subject();
        allowedSubject.getPrincipals().add(allowedPrincipal);

        deniedSubject = new Subject();
        deniedSubject.getPrincipals().add(new HttpPrincipal("denied-user"));

        gmsServiceURI = new LocalAuthority().getServiceURI(Standards.GMS_GROUPS_01.toString());
        allowedGroup = new Group(new GroupURI(gmsServiceURI + "?allowed-group"));
    }

    @Test
    public void testGetAuthUserAndGroup() {
        try {
            GroupPersistenceImpl impl = new GroupPersistenceImpl();

            GroupPersistenceImpl.AuthUserAndGroup auth;

            try {
                auth = impl.getAuthUserAndGroup(null);
                fail("null group name should throw exception");
            } catch (IllegalArgumentException expected) {
            }

            auth = impl.getAuthUserAndGroup("foo");
            assertNull("should be null for unknown group name", auth);

            auth = impl.getAuthUserAndGroup(ALLOWED_USER_PREFIX + "123");
            assertNotNull("should not be null", auth);
            assertNotNull(auth.authUser);
            assertEquals(auth.authUser, allowedPrincipal);
            assertNull(auth.authGroup);

            auth = impl.getAuthUserAndGroup(ALLOWED_GROUP_PREFIX + "123");
            assertNotNull("should not be null", auth);
            assertNotNull(auth.authUser);
            assertEquals(auth.authUser, allowedPrincipal);
            assertNotNull(auth.authGroup);
            assertEquals(auth.authGroup, allowedGroup);
        } catch (Exception unexpected) {
            log.error("unexpected exception", unexpected);
            fail("unexpected exception: " + unexpected);
        }
    }

    @Test
    public void testValidateGroupWithUser() {
        try {
            GroupPersistenceImpl impl = new GroupPersistenceImpl();

            // non-matching group names
            GroupPersistenceImpl.AuthUserAndGroup authUserAndGroup;
            authUserAndGroup = impl.validateGroupName(allowedSubject, "some-group");
            assertNull("auth user is not null", authUserAndGroup);

            authUserAndGroup = impl.validateGroupName(deniedSubject, "some-group");
            assertNull("auth user is not null", authUserAndGroup);

            // matching DENY-
            for (String name : new String[] {"DENY-123", "deny-123", "Deny-123"}) {
                try {
                    impl.validateGroupName(allowedSubject, name);
                    fail("denied group prefix should throw AccessControlException: " + name);
                } catch (AccessControlException expected) {
                    log.debug("caught expected exception: " + expected);
                }
            }

            // matching ALLOWED_USER-
            authUserAndGroup = impl.validateGroupName(allowedSubject, "ALLOWED_USER-123");
            assertNotNull("auth user is null", authUserAndGroup);
            assertEquals("", new HttpPrincipal("allowed-user"), authUserAndGroup.authUser);

            // denied user
            try {
                impl.validateGroupName(deniedSubject, "ALLOWED_USER-123");
                fail("denied subject should throw AccessControlException");
            } catch (AccessControlException expected) {
                log.debug("caught expected exception: " + expected);
            }
        } catch (Exception unexpected) {
            log.error("unexpected exception", unexpected);
            fail("unexpected exception: " + unexpected);
        }
    }

    @Test
    public void testValidateGroupWithGroup() {
        try {
            // non-matching ALLOWED_USER_AND_GROUP-
            GroupPersistenceImpl impl = new GroupPersistenceImpl() {
                @Override
                boolean isMember(String groupID) throws UserNotFoundException, GroupNotFoundException, TransientException {
                    return false;
                }
            };

            try {
                impl.validateGroupName(deniedSubject, "ALLOWED_USER_AND_GROUP-123");
                fail("subject not in group should throw exception");
            } catch (AccessControlException expected) {
            }

            // matching ALLOWED_USER_AND_GROUP-
            impl = new GroupPersistenceImpl() {
                @Override
                boolean isMember(String groupID) throws UserNotFoundException, GroupNotFoundException, TransientException {
                    return true;
                }
            };

            GroupPersistenceImpl.AuthUserAndGroup authUserAndGroup =
                impl.validateGroupName(deniedSubject, "ALLOWED_USER_AND_GROUP-123");
            assertNotNull("auth user is null", authUserAndGroup);
            assertEquals("", new HttpPrincipal("allowed-user"), authUserAndGroup.authUser);
        } catch (Exception unexpected) {
            log.error("unexpected exception", unexpected);
            fail("unexpected exception: " + unexpected);
        }
    }

    @Test
    public void testValidateGroupWithoutHttpPrincipal() {
        Subject x500Subject = new Subject();
        x500Subject.getPrincipals().add(new X500Principal("CN=x500 only,OU=cadc,O=hia,C=ca"));
        try {
            GroupPersistenceImpl impl = new GroupPersistenceImpl() {
                @Override
                boolean isMember(String groupID) {
                    return false;
                }
            };
            for (String name : new String[] {"ALLOWED_USER-123", "ALLOWED_USER_AND_GROUP-123"}) {
                try {
                    impl.validateGroupName(x500Subject, name);
                    fail("subject without http identity should throw AccessControlException: " + name);
                } catch (AccessControlException expected) {
                    log.debug("caught expected exception: " + expected);
                }
            }

            // member of the configured group
            impl = new GroupPersistenceImpl() {
                @Override
                boolean isMember(String groupID) {
                    return true;
                }
            };
            GroupPersistenceImpl.AuthUserAndGroup authUserAndGroup =
                impl.validateGroupName(x500Subject, "ALLOWED_USER_AND_GROUP-123");
            assertNotNull("auth user is null", authUserAndGroup);
            assertEquals(allowedGroup, authUserAndGroup.authGroup);
        } catch (Exception unexpected) {
            log.error("unexpected exception", unexpected);
            fail("unexpected exception: " + unexpected);
        }
    }

    @Test
    public void testServiceConfigKeysAreNotReservedPrefixes() {
        GroupPersistenceImpl impl = new GroupPersistenceImpl();
        for (String key : new String[] {GroupsConfig.RESOURCE_ID, GroupsConfig.READ_USERS}) {
            assertNull("config key used as reserved prefix: " + key, impl.getAuthUserAndGroup(key + "-group"));
        }
    }

    @Test
    public void testPrefixesAreCaseInsensitive() {
        GroupPersistenceImpl impl = new GroupPersistenceImpl();
        for (String name : new String[] {"allowed_user-123", "Allowed_User-123"}) {
            GroupPersistenceImpl.AuthUserAndGroup auth = impl.getAuthUserAndGroup(name);
            assertNotNull("reserved prefix: " + name, auth);
            assertEquals(ALLOWED_USER_PREFIX, auth.prefix);
        }

        // longest prefix wins regardless of case
        for (String name : new String[] {"overlap-sub-123", "OVERLAP-sub-123", "Overlap-Sub-123"}) {
            GroupPersistenceImpl.AuthUserAndGroup auth = impl.getAuthUserAndGroup(name);
            assertNotNull("reserved prefix: " + name, auth);
            assertEquals("OVERLAP-SUB-", auth.prefix);
            assertEquals(new HttpPrincipal("other-user"), auth.authUser);
        }
    }

    @Test
    public void testOverlappingPrefixesLongestWins() {
        GroupPersistenceImpl impl = new GroupPersistenceImpl();

        GroupPersistenceImpl.AuthUserAndGroup auth = impl.getAuthUserAndGroup("OVERLAP-123");
        assertNotNull(auth);
        assertEquals("OVERLAP-", auth.prefix);
        assertEquals(allowedPrincipal, auth.authUser);

        auth = impl.getAuthUserAndGroup("OVERLAP-SUB-123");
        assertNotNull(auth);
        assertEquals("OVERLAP-SUB-", auth.prefix);
        assertEquals(new HttpPrincipal("other-user"), auth.authUser);
    }

    @Test
    public void testEmptyGroupName() {
        GroupPersistenceImpl impl = new GroupPersistenceImpl();
        try {
            impl.getAuthUserAndGroup("");
            fail("empty group name should throw exception");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("group name"));
        }
    }

    @Test
    public void testInvalidAuthGroupURI() {
        GroupPersistenceImpl impl = new GroupPersistenceImpl();
        try {
            impl.getAuthUserAndGroup("BAD_GROUP_URI-1");
            fail("invalid auth group URI should throw exception");
        } catch (RuntimeException expected) {
            assertTrue("cause: " + expected,
                expected.getCause() instanceof URISyntaxException);
        }
    }

    @Test
    public void testExtraAuthGroupTokenFails() {
        GroupPersistenceImpl impl = new GroupPersistenceImpl();
        try {
            impl.getAuthUserAndGroup("EXTRA_TOKEN-1");
            fail("extra config token should throw exception");
        } catch (RuntimeException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("EXTRA_TOKEN-"));
            assertTrue(expected.getMessage(), expected.getMessage().contains("3 tokens"));
        }
    }

    @Test
    public void testAddGroupWithoutReservedPrefix() {
        try {
            final GroupPersistenceImpl impl = new GroupPersistenceImpl() {
                Group g;

                @Override
                AuthUserAndGroup validateGroupName(Subject caller, String gname) {
                    return null;
                }

                @Override
                Group superAddGroup(final Group group) {
                    return g = group;
                }

                @Override
                Group superGetGroup(final Group group) {
                    return g;
                }
            };

            final Group expected = new Group(new GroupURI(gmsServiceURI + "?foo"));

            Group actual = Subject.doAs(allowedSubject, (PrivilegedExceptionAction<Group>) () -> {
                impl.addGroup(expected);
                return impl.superGetGroup(expected);
            });

            assertNotNull("group is null", actual);
            assertEquals("groups do not match", expected, actual);
        } catch (Exception unexpected) {
            log.error("unexpected exception", unexpected);
            fail("unexpected exception: " + unexpected);
        }
    }

    @Test
    public void testAddGroupWithReservedPrefix() throws Exception {
        ReservedPrefixPersistence impl = new ReservedPrefixPersistence();

        // the configured user owns the group, whoever creates it
        Group added = Subject.doAs(allowedSubject, (PrivilegedExceptionAction<Group>) () ->
            impl.addGroup(new Group(new GroupURI(gmsServiceURI + "?" + ALLOWED_USER_PREFIX + "123"))));
        assertEquals(allowedPrincipal, added.getOwner().getHttpPrincipal());
        assertTrue("admin groups", added.getGroupAdmins().isEmpty());
        assertTrue("added as the configured user", impl.addedBy.getPrincipals().contains(allowedPrincipal));

        // a member of the configured group creates it: also administered by the configured group
        Group added2 = Subject.doAs(deniedSubject, (PrivilegedExceptionAction<Group>) () ->
            impl.addGroup(new Group(new GroupURI(gmsServiceURI + "?" + ALLOWED_GROUP_PREFIX + "123"))));
        assertEquals(allowedPrincipal, added2.getOwner().getHttpPrincipal());
        assertEquals("admin groups", 1, added2.getGroupAdmins().size());
        assertTrue("admin group", added2.getGroupAdmins().contains(allowedGroup));
        assertTrue("added as the configured user", impl.addedBy.getPrincipals().contains(allowedPrincipal));
        assertFalse("added as the caller", impl.addedBy.getPrincipals().contains(new HttpPrincipal("denied-user")));
    }

    @Test
    public void testAddGroupWithReservedPrefixErrors() throws Exception {
        ReservedPrefixPersistence impl = new ReservedPrefixPersistence();
        Group group = new Group(new GroupURI(gmsServiceURI + "?" + ALLOWED_USER_PREFIX + "123"));

        Exception[] errors = new Exception[] {
            new GroupAlreadyExistsException("exists"),
            new UserNotFoundException("no user"),
            new GroupNotFoundException("no group"),
            new TransientException("try later"),
            new AccessControlException("denied")
        };
        for (Exception error : errors) {
            impl.error = error;
            try {
                Subject.doAs(allowedSubject, (PrivilegedExceptionAction<Group>) () -> impl.addGroup(group));
                fail("expected " + error.getClass().getSimpleName());
            } catch (PrivilegedActionException e) {
                assertEquals(error.getClass(), e.getException().getClass());
                assertEquals(error.getMessage(), e.getException().getMessage());
            } catch (RuntimeException e) {
                // TransientException and AccessControlException are not wrapped by Subject.doAs
                assertEquals(error, e);
            }
        }
    }

    // reserved group name prefix rules without LDAP: the caller is a member of any group
    private static class ReservedPrefixPersistence extends GroupPersistenceImpl {
        Subject addedBy;
        Exception error;

        @Override
        IdentityManagerImpl getIdentityManager() {
            return new IdentityManagerImpl() {
                @Override
                public void augmentSubject(Subject subject) {
                }
            };
        }

        @Override
        boolean isMember(String groupID) {
            return true;
        }

        @Override
        Group superAddGroup(Group group)
            throws GroupAlreadyExistsException, TransientException, UserNotFoundException, GroupNotFoundException {
            addedBy = AuthenticationUtil.getCurrentSubject();
            if (error instanceof GroupAlreadyExistsException) {
                throw (GroupAlreadyExistsException) error;
            } else if (error instanceof UserNotFoundException) {
                throw (UserNotFoundException) error;
            } else if (error instanceof GroupNotFoundException) {
                throw (GroupNotFoundException) error;
            } else if (error instanceof TransientException) {
                throw (TransientException) error;
            } else if (error instanceof RuntimeException) {
                throw (RuntimeException) error;
            }
            return group;
        }
    }
}
