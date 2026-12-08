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
************************************************************************
*/

package org.opencadc.gms;

import ca.nrc.cadc.ac.Group;
import ca.nrc.cadc.ac.GroupAlreadyExistsException;
import ca.nrc.cadc.ac.GroupNotFoundException;
import ca.nrc.cadc.ac.User;
import ca.nrc.cadc.ac.UserNotFoundException;
import ca.nrc.cadc.ac.client.GMSClient;
import ca.nrc.cadc.ac.client.UserClient;
import ca.nrc.cadc.ac.xml.GroupWriter;
import ca.nrc.cadc.auth.AuthMethod;
import ca.nrc.cadc.auth.AuthenticationUtil;
import ca.nrc.cadc.auth.HttpPrincipal;
import ca.nrc.cadc.auth.NumericPrincipal;
import ca.nrc.cadc.net.FileContent;
import ca.nrc.cadc.net.HttpDelete;
import ca.nrc.cadc.net.HttpGet;
import ca.nrc.cadc.net.HttpPost;
import ca.nrc.cadc.net.HttpUpload;
import ca.nrc.cadc.net.NetUtil;
import ca.nrc.cadc.reg.Standards;
import ca.nrc.cadc.reg.client.RegistryClient;
import ca.nrc.cadc.util.Log4jInit;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.AccessControlException;
import java.security.Principal;
import java.security.PrivilegedActionException;
import java.security.PrivilegedExceptionAction;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import javax.security.auth.Subject;
import javax.security.auth.x500.X500Principal;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.junit.After;
import org.junit.Assert;
import org.junit.Test;

/**
 * Group permissions and membership edge cases:
 * - read: members, admins and the owner
 * - modify (including adding/removing members): admins and the owner
 * - delete: owner only
 * - modify/delete request edge cases (group name mismatch, members without an http identity)
 */
public class GroupPermissionsIntTest {
    private static final Logger log = Logger.getLogger(GroupPermissionsIntTest.class);

    static {
        Log4jInit.setLevel("org.opencadc.gms", Level.INFO);
    }

    private final URI serviceURI = URI.create(ConfigUsers.GMS_SERVICE_ID);
    private final GMSClient gmsClient = new GMSClient(serviceURI);

    private final Subject owner = ConfigUsers.getInstance().getOwnerSubject();
    private final Subject member = ConfigUsers.getInstance().getMemberSubject();
    private final Subject registered = ConfigUsers.getInstance().getRegisteredSubject();

    private final HttpPrincipal memberID = new HttpPrincipal(ConfigUsers.getInstance().getMemberUsername());
    private final HttpPrincipal registeredID = new HttpPrincipal(ConfigUsers.getInstance().getRegisteredUsername());

    // groups created by the test, deleted by the owner after each test
    private final List<String> created = new ArrayList<>();

    @After
    public void cleanup() {
        for (String name : created) {
            try {
                as(owner, () -> {
                    gmsClient.deleteGroup(name);
                    return null;
                });
            } catch (GroupNotFoundException ignore) {
                // deleted by the test
            } catch (Exception ex) {
                log.warn("could not delete test group " + name + ": " + ex);
            }
            UsersInit.purgeGroup(name);
        }
    }

    @Test
    public void testMemberCannotModify() throws Exception {
        final String name = createGroup(memberID, null);

        // read is allowed
        Group g = as(member, () -> gmsClient.getGroup(name));
        Assert.assertEquals(name, g.getID().getName());

        assertDenied("update", member, () -> {
            g.description = "updated by a member";
            return gmsClient.updateGroup(g);
        });
        assertDenied("add user member", member, () -> {
            gmsClient.addUserMember(name, registeredID);
            return null;
        });
        assertDenied("remove user member", member, () -> {
            gmsClient.removeUserMember(name, memberID);
            return null;
        });
        assertDenied("delete", member, () -> {
            gmsClient.deleteGroup(name);
            return null;
        });

        Group actual = as(owner, () -> gmsClient.getGroup(name));
        Assert.assertNull("description", actual.description);
        Assert.assertEquals("user members", 1, actual.getUserMembers().size());
    }

    @Test
    public void testNonMemberCannotRead() throws Exception {
        final String name = createGroup(null, null);
        assertDenied("read", registered, () -> gmsClient.getGroup(name));
    }

    @Test
    public void testAdminCannotDelete() throws Exception {
        final String name = createGroup(null, memberID);

        // the admin manages members...
        as(member, () -> {
            gmsClient.addUserMember(name, registeredID);
            return null;
        });
        Assert.assertTrue("member added by admin", hasUserMember(name, registeredID));
        as(member, () -> {
            gmsClient.removeUserMember(name, registeredID);
            return null;
        });
        Assert.assertFalse("member removed by admin", hasUserMember(name, registeredID));

        // ...but only the owner can delete the group
        assertDenied("delete", member, () -> {
            gmsClient.deleteGroup(name);
            return null;
        });
        Assert.assertNotNull("group deleted", as(owner, () -> gmsClient.getGroup(name)));
    }

    @Test
    public void testAdminGroupRevocation() throws Exception {
        final String adminGroup = createGroup(memberID, null);
        final String name = createGroup(null, null);
        as(owner, () -> {
            Group g = gmsClient.getGroup(name);
            g.getGroupAdmins().add(new Group(new GroupURI(serviceURI, adminGroup)));
            return gmsClient.updateGroup(g);
        });

        // admin through the admin group
        as(member, () -> {
            gmsClient.addUserMember(name, registeredID);
            return null;
        });
        Assert.assertTrue("member added by group admin", hasUserMember(name, registeredID));

        // no longer an admin once removed from the admin group
        as(owner, () -> {
            gmsClient.removeUserMember(adminGroup, memberID);
            return null;
        });
        assertDenied("remove user member after revocation", member, () -> {
            gmsClient.removeUserMember(name, registeredID);
            return null;
        });
        Assert.assertTrue("member removed by revoked admin", hasUserMember(name, registeredID));
    }

    @Test
    public void testRemoveNonMemberUser() throws Exception {
        final String name = createGroup(memberID, null);
        assertFails("remove non-member user", UserNotFoundException.class, () -> {
            gmsClient.removeUserMember(name, registeredID);
            return null;
        });
        assertMembers(name, 1, 0);
    }

    @Test
    public void testRemoveNonMemberGroup() throws Exception {
        final String name = createGroup(memberID, null);
        final String other = createGroup(null, null);
        assertFails("remove non-member group", GroupNotFoundException.class, () -> {
            gmsClient.removeGroupMember(name, other);
            return null;
        });
        assertMembers(name, 1, 0);
    }

    @Test
    public void testAddUnknownUser() throws Exception {
        final String name = createGroup(memberID, null);
        assertFails("add unknown user", UserNotFoundException.class, () -> {
            gmsClient.addUserMember(name, new HttpPrincipal("no-such-user-" + UUID.randomUUID()));
            return null;
        });
        assertMembers(name, 1, 0);
    }

    @Test
    public void testAddUnknownGroup() throws Exception {
        final String name = createGroup(memberID, null);
        assertFails("add unknown group", GroupNotFoundException.class, () -> {
            gmsClient.addGroupMember(name, "no-such-group-" + UUID.randomUUID());
            return null;
        });
        assertMembers(name, 1, 0);
    }

    @Test
    public void testAddExistingUserMember() throws Exception {
        final String name = createGroup(memberID, null);
        // 409: GMSClient reports it as an IOException
        assertFails("add existing user member", IOException.class, () -> {
            gmsClient.addUserMember(name, memberID);
            return null;
        });
        assertMembers(name, 1, 0);
    }

    @Test
    public void testAddGroupToItself() throws Exception {
        final String name = createGroup(memberID, null);
        assertFails("add group to itself", IllegalArgumentException.class, () -> {
            gmsClient.addGroupMember(name, name);
            return null;
        });
        assertMembers(name, 1, 0);
    }

    @Test
    public void testSearchInvalidRole() throws Exception {
        RegistryClient rc = new RegistryClient();
        final URL url = new URL(rc.getServiceURL(serviceURI, Standards.GMS_SEARCH_10, AuthMethod.CERT)
                .toExternalForm() + "?ROLE=foo");
        int code = as(member, () -> {
            HttpGet get = new HttpGet(url, new ByteArrayOutputStream());
            get.run();
            return get.getResponseCode();
        });
        Assert.assertEquals("response code for " + url, 400, code);
    }

    @Test
    public void testRecreateDeletedGroup() throws Exception {
        final String name = createGroup(memberID, null);
        as(owner, () -> {
            gmsClient.deleteGroup(name);
            return null;
        });

        // deleted group names stay allocated to the owner
        final Group again = new Group(new GroupURI(serviceURI, name));
        assertFails("create deleted group as another user", GroupAlreadyExistsException.class, member,
            () -> gmsClient.createGroup(again));
        assertFails("get deleted group", GroupNotFoundException.class, () -> gmsClient.getGroup(name));

        as(owner, () -> gmsClient.createGroup(again));
        Group g = as(owner, () -> gmsClient.getGroup(name));
        Assert.assertEquals("owner", ConfigUsers.getInstance().getOwnerUsername(), g.getOwner().getHttpPrincipal().getName());
        assertMembers(name, 0, 0);
    }

    @Test
    public void testModifyGroupNameMismatch() throws Exception {
        final String name = createGroup(memberID, null);
        final String other = createGroup(memberID, null);

        // body for a different group than the one in the path
        Group body = as(owner, () -> gmsClient.getGroup(other));
        body.description = "modified through " + name;
        body.getUserMembers().clear();
        Assert.assertEquals("response code", 400, postGroup(name, body));
        Assert.assertEquals("response code (no group in path)", 400, postGroup(null, body));

        Group actual = as(owner, () -> gmsClient.getGroup(other));
        Assert.assertNull("description", actual.description);
        assertMembers(other, 1, 0);
        assertMembers(name, 1, 0);
    }

    @Test
    public void testDeleteGroupWithX500OnlyMember() throws Exception {
        final X500Principal x500 = new X500Principal("CN=gmsinttest" + System.currentTimeMillis() + ",OU=cadc,O=hia,C=ca");
        final UserClient userClient = new UserClient(URI.create(ConfigUsers.AC_SERVICE_ID));
        as(ConfigUsers.getInstance().getPrivSubject(), () -> userClient.createUser(x500));
        try {
            final String name = createGroup(null, null);
            as(owner, () -> {
                gmsClient.addUserMember(name, x500);
                return null;
            });
            Group g = as(owner, () -> gmsClient.getGroup(name));
            Assert.assertEquals("user members", 1, g.getUserMembers().size());
            Assert.assertTrue("x500 member", g.getUserMembers().iterator().next().getIdentities().contains(x500));

            as(owner, () -> {
                gmsClient.deleteGroup(name);
                return null;
            });
            assertFails("get deleted group", GroupNotFoundException.class, () -> gmsClient.getGroup(name));
        } finally {
            deleteUser(x500);
        }
    }

    @Test
    public void testUserMemberByHttpID() throws Exception {
        checkAddRemoveUserMember(HttpPrincipal.class);
    }

    @Test
    public void testUserMemberByX500ID() throws Exception {
        checkAddRemoveUserMember(X500Principal.class);
    }

    @Test
    public void testUserMemberByCadcID() throws Exception {
        checkAddRemoveUserMember(NumericPrincipal.class);
    }

    @Test
    public void testUserMemberUnsupportedIdType() throws Exception {
        final String name = createGroup(memberID, null);
        final String username = ConfigUsers.getInstance().getMemberUsername();
        for (String idType : new String[] {"POSIX", "OpenID", "unknown"}) {
            Assert.assertEquals("add with idType=" + idType, 400, putUserMember(name, username, idType));
            Assert.assertEquals("remove with idType=" + idType, 400, deleteUserMember(name, username, idType));
        }
        assertMembers(name, 1, 0);
    }

    // add and remove the member user identified by its principal of the given type
    private void checkAddRemoveUserMember(Class<? extends Principal> idClass) throws Exception {
        Set<? extends Principal> ids = ConfigUsers.getInstance().getAugmentedMemberSubject().getPrincipals(idClass);
        Assert.assertFalse("member has a " + idClass.getSimpleName(), ids.isEmpty());
        final Principal id = ids.iterator().next();

        final String name = createGroup(null, null);
        as(owner, () -> {
            gmsClient.addUserMember(name, id);
            return null;
        });
        assertMembers(name, 1, 0);
        Assert.assertTrue("member added by " + idClass.getSimpleName(), hasUserMember(name, memberID));

        as(owner, () -> {
            gmsClient.removeUserMember(name, id);
            return null;
        });
        assertMembers(name, 0, 0);
    }

    // DELETE /groups/{name}/userMembers/{userID}?idType={idType}; returns the response code
    private int deleteUserMember(String name, String userID, String idType) throws Exception {
        HttpDelete delete = new HttpDelete(userMemberURL(name, userID, idType), false);
        as(owner, () -> {
            delete.run();
            return null;
        });
        return delete.getResponseCode();
    }

    private URL userMemberURL(String name, String userID, String idType) throws Exception {
        URL groupsURL = new RegistryClient().getServiceURL(serviceURI, Standards.GMS_GROUPS_01, AuthMethod.CERT);
        return new URL(groupsURL + "/" + name + "/userMembers/" + NetUtil.encode(userID) + "?idType=" + idType);
    }

    // PUT /groups/{name}/userMembers/{userID}?idType={idType}; returns the response code
    private int putUserMember(String name, String userID, String idType) throws Exception {
        HttpUpload put = new HttpUpload(new ByteArrayInputStream(new byte[0]), userMemberURL(name, userID, idType));
        put.setContentType("application/x-www-form-urlencoded");
        as(owner, () -> {
            put.run();
            return null;
        });
        return put.getResponseCode();
    }

    // POST the group to /groups/{name}; returns the response code
    private int postGroup(String name, Group group) throws Exception {
        URL groupsURL = new RegistryClient().getServiceURL(serviceURI, Standards.GMS_GROUPS_01, AuthMethod.CERT);
        URL url = new URL(groupsURL.toExternalForm() + (name == null ? "" : "/" + name));
        StringBuilder xml = new StringBuilder();
        new GroupWriter().write(group, xml);
        return as(owner, () -> {
            HttpPost post = new HttpPost(url, new FileContent(xml.toString(), "application/xml", StandardCharsets.UTF_8), false);
            post.run();
            log.debug("POST " + url + ": " + post.getResponseCode() + " " + post.getThrowable());
            return post.getResponseCode();
        });
    }

    private void deleteUser(X500Principal x500) {
        try {
            URL usersURL = new RegistryClient().getServiceURL(URI.create(ConfigUsers.AC_SERVICE_ID),
                Standards.UMS_USERS_01, AuthMethod.CERT);
            URL url = new URL(usersURL.toExternalForm() + "/" + NetUtil.encode(x500.getName())
                + "?idType=" + AuthenticationUtil.getPrincipalType(x500) + "&hard=true");
            HttpDelete delete = new HttpDelete(url, false);
            as(ConfigUsers.getInstance().getPrivSubject(), () -> {
                delete.run();
                return null;
            });
            if (delete.getResponseCode() != 200) {
                log.warn("could not delete test user " + x500 + ": " + delete.getResponseCode());
            }
        } catch (Exception ex) {
            log.warn("could not delete test user " + x500 + ": " + ex);
        }
    }

    // create a group owned by the owner user, with an optional user member and user admin
    private String createGroup(HttpPrincipal userMember, HttpPrincipal userAdmin) throws Exception {
        final String name = "testGroupPermissions-" + UUID.randomUUID();
        final Group g = new Group(new GroupURI(serviceURI, name));
        if (userMember != null) {
            g.getUserMembers().add(user(userMember));
        }
        if (userAdmin != null) {
            g.getUserAdmins().add(user(userAdmin));
        }
        as(owner, () -> gmsClient.createGroup(g));
        created.add(name);
        return name;
    }

    private boolean hasUserMember(String name, HttpPrincipal userID) throws Exception {
        Group g = as(owner, () -> gmsClient.getGroup(name));
        for (User u : g.getUserMembers()) {
            if (userID.equals(u.getHttpPrincipal())) {
                return true;
            }
        }
        return false;
    }

    private void assertDenied(String operation, Subject subject, PrivilegedExceptionAction<?> action)
            throws Exception {
        assertFails(operation, AccessControlException.class, subject, action);
    }

    // operation as the group owner
    private void assertFails(String operation, Class<? extends Exception> expected,
                             PrivilegedExceptionAction<?> action) throws Exception {
        assertFails(operation, expected, owner, action);
    }

    private void assertFails(String operation, Class<? extends Exception> expected, Subject subject,
                             PrivilegedExceptionAction<?> action) throws Exception {
        try {
            as(subject, action);
        } catch (Exception ex) {
            if (expected.isInstance(ex)) {
                log.debug(operation + ": caught expected: " + ex);
                return;
            }
            Assert.fail(operation + ": expected " + expected.getSimpleName() + ", got: " + ex);
        }
        Assert.fail(operation + ": expected " + expected.getSimpleName());
    }

    private void assertMembers(String name, int userMembers, int groupMembers) throws Exception {
        Group g = as(owner, () -> gmsClient.getGroup(name));
        Assert.assertEquals("user members", userMembers, g.getUserMembers().size());
        Assert.assertEquals("group members", groupMembers, g.getGroupMembers().size());
    }

    private static User user(HttpPrincipal p) {
        User u = new User();
        u.getIdentities().add(p);
        return u;
    }

    private static <T> T as(Subject subject, PrivilegedExceptionAction<T> action) throws Exception {
        try {
            return Subject.doAs(subject, action);
        } catch (PrivilegedActionException e) {
            throw e.getException();
        }
    }
}

