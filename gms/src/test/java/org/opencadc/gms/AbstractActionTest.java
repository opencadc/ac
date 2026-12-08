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
import ca.nrc.cadc.ac.UserNotFoundException;
import ca.nrc.cadc.auth.HttpPrincipal;
import ca.nrc.cadc.auth.IdentityType;
import ca.nrc.cadc.auth.NumericPrincipal;
import ca.nrc.cadc.net.ResourceNotFoundException;
import ca.nrc.cadc.rest.SyncInput;
import ca.nrc.cadc.util.Log4jInit;
import ca.nrc.cadc.util.PropertiesReader;
import java.net.URI;
import java.security.Principal;
import java.security.PrivilegedExceptionAction;
import java.util.Arrays;
import java.util.Collections;
import java.util.UUID;
import javax.security.auth.Subject;
import javax.security.auth.x500.X500Principal;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class AbstractActionTest {
    private static final Logger log = Logger.getLogger(AbstractActionTest.class);

    private AbstractAction abstractAction;

    @BeforeClass
    public static void beforeClass() throws Exception {
        Log4jInit.setLevel("org.opencadc.gms", Level.INFO);
        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, GroupsConfigTest.TEST_CONFIG_DIR);
    }

    @Before
    public void setUp() {

        abstractAction = new AbstractAction() {
            @Override
            protected void doGroupAction() {

            }
        };
    }

    @Test
    public void testSetRequestInputValidPath() {
        checkPath("/groupName/userMembers/memberName", "groupName", "memberName", IdentityType.USERNAME.getValue());
        checkPath("/groupName/userMembers/memberName?idType=HTTP", "groupName", "memberName", IdentityType.USERNAME.getValue());
        checkPath("/groupName/userMembers/cn=memberName?idType=X500", "groupName", "cn=memberName", IdentityType.X500.getValue());
        checkPath("/groupName/userMembers/123?idType=CADC", "groupName", "123", IdentityType.CADC.getValue());

        checkPath("/groupName/groupMembers/memberGroup", "groupName", "memberGroup", null);
    }

    private void checkPath(String path, String expectedGroupName, String expectedMemberName, String expectedUserIDType) {
        abstractAction.setSyncInput(new SyncInput() {
            @Override
            public String getPath() {
                return path.split("\\?")[0];
            }

            @Override
            public String getParameter(String name) {
                if (path.contains("?")) {
                    return path.split("\\?")[1].split("idType=")[1];
                }
                return null;
            }
        });
        abstractAction.setRequestInput();
        AbstractAction.RequestInput requestInput = abstractAction.requestInput;
        assertEquals(expectedGroupName, requestInput.groupName);
        assertEquals(expectedMemberName, requestInput.memberName);
        assertEquals(expectedUserIDType, requestInput.userIDType);
    }

    @Test
    public void testCreateUserPrincipal() {
        assertEquals(new HttpPrincipal("user"), AbstractAction.createUserPrincipal("user", IdentityType.USERNAME.getValue()));
        assertEquals(new X500Principal("CN=user,OU=cadc,O=hia,C=ca"),
                AbstractAction.createUserPrincipal("CN=user,OU=cadc,O=hia,C=ca", IdentityType.X500.getValue()));
        UUID id = UUID.randomUUID();
        assertEquals(new NumericPrincipal(id), AbstractAction.createUserPrincipal(id.toString(), IdentityType.CADC.getValue()));

        for (String idType : new String[] {IdentityType.POSIX.getValue(), IdentityType.OPENID.getValue(), "unknown"}) {
            try {
                AbstractAction.createUserPrincipal("1234", idType);
                fail("expected IllegalArgumentException for idType " + idType);
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains(idType));
            }
        }
    }

    @Test(expected = IllegalArgumentException.class)
    public void testSetRequestInputInvalidPath() {
        abstractAction.setSyncInput(new SyncInput() {
            @Override
            public String getPath() {
                return "/invalid/path/with/too/many/segments";
            }

            @Override
            public String getParameter(String name) {
                return null;
            }
        });

        abstractAction.setRequestInput();
    }

    @Test
    public void testSetRequestInputInvalidMemberPath() {
        for (String path : new String[] {"/groupName/userMembers", "/groupName/foo/memberName",
            "/groupName/members/memberName", "/groupName/userAdmins/memberName"}) {
            try {
                checkPath(path, null, null, null);
                fail("expected IllegalArgumentException for path " + path);
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains(path));
            }
        }
    }

    @Test
    public void testSetRequestInputNoMember() {
        checkPath("/groupName", "groupName", null, null);
    }

    @Test
    public void testReadSubject() throws Exception {
        GroupsConfig config = new GroupsConfig();

        X500Principal reader = new X500Principal("CN=reader,OU=cadc,O=hia,C=ca");
        assertEquals(reader, readSubject(config, reader).getPrincipals(X500Principal.class).iterator().next());
        assertNotNull("case insensitive", readSubject(config, new X500Principal("cn=Reader,ou=CADC,o=hia,c=ca")));

        X500Principal otherReader = new X500Principal("CN=other reader,OU=cadc,O=hia,C=ca");
        assertEquals(otherReader,
            readSubject(config, otherReader).getPrincipals(X500Principal.class).iterator().next());

        // a reader identified by an extra principal
        assertNotNull(readSubject(config, new HttpPrincipal("someone"), reader));

        assertNull("other x500", readSubject(config, new X500Principal("CN=not a reader,OU=cadc,O=hia,C=ca")));
        assertNull("http only", readSubject(config, new HttpPrincipal("reader")));
        assertNull("anonymous", readSubject(config));
    }

    private Subject readSubject(GroupsConfig config, Principal... principals) throws Exception {
        Subject caller = new Subject();
        caller.getPrincipals().addAll(Arrays.asList(principals));
        abstractAction.readSubject = null;
        Subject.doAs(caller, (PrivilegedExceptionAction<Object>) () -> {
            abstractAction.setReadSubject(config);
            return null;
        });
        return abstractAction.readSubject;
    }

    @Test
    public void testUserNotFoundIsResourceNotFound() throws Exception {
        AbstractAction action = new AbstractAction() {
            @Override
            protected void doGroupAction() throws Exception {
                throw new UserNotFoundException("no such user");
            }
        };
        try {
            action.doAction();
            fail("expected ResourceNotFoundException");
        } catch (ResourceNotFoundException expected) {
            assertEquals("no such user", expected.getMessage());
            assertTrue(expected.getCause() instanceof UserNotFoundException);
        }
    }

    @Test
    public void testGetLogGroupInfo() {
        assertEquals("g: deleted members [], added members []",
            abstractAction.getLogGroupInfo("g", null, null));
        assertEquals("g: deleted members [a], added members [b, c]",
            abstractAction.getLogGroupInfo("g", Collections.singletonList("a"), Arrays.asList("b", "c")));
        // a member with no displayable identity contributes a null name and must not fail the log line
        assertEquals("g: deleted members [a], added members []",
            abstractAction.getLogGroupInfo("g", Arrays.asList("a", null), Collections.singletonList(null)));
    }

    @Test
    public void testGetInputGroup() throws Exception {
        Group group = new Group(new GroupURI(URI.create("ivo://opencadc.ca/gms"), "groupName"));
        abstractAction.setSyncInput(new SyncInput() {
            @Override
            public Object getContent(String name) {
                return GroupContentHandler.INLINE_CONTENT_TAG.equals(name) ? group : null;
            }
        });
        assertEquals(group, abstractAction.getInputGroup());

        // GroupContentHandler stores an empty body under the error tag
        abstractAction.setSyncInput(new SyncInput() {
            @Override
            public Object getContent(String name) {
                return GroupContentHandler.INLINE_ERROR_TAG.equals(name) ? "No inline content" : null;
            }
        });
        try {
            abstractAction.getInputGroup();
            fail("expected IllegalArgumentException for missing group");
        } catch (IllegalArgumentException expected) {
            log.debug("caught expected: " + expected);
        }
    }
}
