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

import ca.nrc.cadc.ac.GroupNotFoundException;
import ca.nrc.cadc.ac.User;
import ca.nrc.cadc.ac.UserNotFoundException;
import ca.nrc.cadc.ac.server.UserPersistence;
import ca.nrc.cadc.net.ResourceNotFoundException;
import java.lang.reflect.Proxy;
import javax.security.auth.x500.X500Principal;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.opencadc.gms.ActionTestUtil.group;
import static org.opencadc.gms.ActionTestUtil.httpUser;

/**
 * DELETE /groups requests, including member removal, without LDAP.
 */
public class DeleteActionTest {

    private final TestDelete action = new TestDelete();

    @Test
    public void testDeleteWithoutGroupName() throws Exception {
        ActionTestUtil.MemoryGroups store = new ActionTestUtil.MemoryGroups();
        action.groupPersistence = store;
        for (String name : new String[] {null, "  "}) {
            action.requestInput.groupName = name;
            try {
                action.doGroupAction();
                fail("expected IllegalArgumentException for group name [" + name + "]");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("Group name"));
            }
        }
        assertTrue(store.deleted.isEmpty());
    }

    @Test
    public void testDeleteMissingGroup() throws Exception {
        ActionTestUtil.MemoryGroups store = new ActionTestUtil.MemoryGroups();
        action.groupPersistence = store;
        ActionTestUtil.setRequest(action, "/missing", null);
        try {
            action.doGroupAction();
            fail("expected GroupNotFoundException");
        } catch (GroupNotFoundException expected) {
            assertTrue(store.deleted.isEmpty());
        }
    }

    @Test
    public void testDeleteGroupWithMembers() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        addMembers(store);
        ActionTestUtil.setRequest(action, "/team", null);
        action.doGroupAction();

        assertEquals("team", store.deleted.get(0));
        assertFalse(store.groups.containsKey("team"));
        assertTrue(store.modified.isEmpty());
    }

    @Test
    public void testRemoveGroupMember() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        store.groups.get("team").getGroupMembers().add(group("child"));
        store.groups.get("team").getGroupMembers().add(group("other"));
        ActionTestUtil.setRequest(action, "/team/groupMembers/child", null);
        action.doGroupAction();

        assertEquals(1, store.modified.size());
        assertFalse(store.modified.get(0).getGroupMembers().contains(group("child")));
        assertTrue(store.modified.get(0).getGroupMembers().contains(group("other")));
    }

    @Test
    public void testRemoveMissingGroupMember() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        store.groups.get("team").getGroupMembers().add(group("child"));
        ActionTestUtil.setRequest(action, "/team/groupMembers/Child", null);
        try {
            action.doGroupAction();
            fail("expected GroupNotFoundException");
        } catch (GroupNotFoundException expected) {
            assertTrue(expected.getMessage().contains("Child"));
        }
        assertTrue("group must not be saved", store.modified.isEmpty());
        assertTrue(store.groups.get("team").getGroupMembers().contains(group("child")));
    }

    @Test
    public void testRemoveUserMember() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        store.groups.get("team").getUserMembers().add(httpUser("carol"));
        User augmented = httpUser("carol");
        augmented.getIdentities().add(new X500Principal("CN=carol,OU=cadc,O=hia,C=ca"));
        action.users = users(augmented);

        ActionTestUtil.setRequest(action, "/team/userMembers/carol", null);
        action.doGroupAction();

        assertEquals(1, store.modified.size());
        assertFalse(store.modified.get(0).getUserMembers().contains(httpUser("carol")));
    }

    @Test
    public void testRemoveMissingUserMember() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        store.groups.get("team").getUserMembers().add(httpUser("carol"));
        action.users = users(httpUser("dave"));
        ActionTestUtil.setRequest(action, "/team/userMembers/dave", null);

        try {
            action.doAction();
            fail("expected ResourceNotFoundException");
        } catch (ResourceNotFoundException expected) {
            assertTrue(expected.getCause() instanceof UserNotFoundException);
            assertTrue(expected.getMessage().contains("dave"));
        }
        assertTrue(store.modified.isEmpty());
        assertTrue(store.groups.get("team").getUserMembers().contains(httpUser("carol")));
    }

    @Test
    public void testRemoveUnknownUser() throws Exception {
        stored("team");
        action.users = users(null);
        ActionTestUtil.setRequest(action, "/team/userMembers/carol", null);
        try {
            action.doGroupAction();
            fail("expected UserNotFoundException");
        } catch (UserNotFoundException expected) {
            assertTrue(expected.getMessage().contains("missing"));
        }
    }

    private ActionTestUtil.MemoryGroups stored(String name) {
        ActionTestUtil.MemoryGroups store = new ActionTestUtil.MemoryGroups();
        store.put(group(name));
        action.groupPersistence = store;
        return store;
    }

    private static void addMembers(ActionTestUtil.MemoryGroups store) {
        store.groups.get("team").getGroupMembers().add(group("child"));
        store.groups.get("team").getUserMembers().add(httpUser("carol"));
        store.groups.get("team").getUserMembers().add(new User());
    }

    private static UserPersistence users(User found) {
        return (UserPersistence) Proxy.newProxyInstance(UserPersistence.class.getClassLoader(),
            new Class<?>[] {UserPersistence.class}, (proxy, method, args) -> {
                if ("getAugmentedUser".equals(method.getName())) {
                    if (found == null) {
                        throw new UserNotFoundException("missing");
                    }
                    return found;
                }
                throw new UnsupportedOperationException(method.getName());
            });
    }

    private static class TestDelete extends DeleteAction {
        private UserPersistence users;

        @Override
        protected UserPersistence getUserPersistence() {
            return users;
        }
    }
}
