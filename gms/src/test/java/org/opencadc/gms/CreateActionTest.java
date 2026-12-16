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
import ca.nrc.cadc.ac.MemberAlreadyExistsException;
import ca.nrc.cadc.ac.User;
import ca.nrc.cadc.auth.PosixPrincipal;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.opencadc.gms.ActionTestUtil.GMS;
import static org.opencadc.gms.ActionTestUtil.assertBadRequest;
import static org.opencadc.gms.ActionTestUtil.group;
import static org.opencadc.gms.ActionTestUtil.httpUser;
import static org.opencadc.gms.ActionTestUtil.output;

/**
 * PUT /groups and PUT /groups/{name}/... requests rejected before any persistence call.
 */
public class CreateActionTest {

    private final CreateAction action = new CreateAction();

    @Test
    public void testCreateGroupWithoutBody() throws Exception {
        assertBadRequest(action, null, null, "Group not specified");
    }

    @Test
    public void testCreateHierarchicalGroup() throws Exception {
        assertBadRequest(action, null, group("parent/child"), "/ not permitted");
    }

    @Test
    public void testAddMemberWithoutMemberName() throws Exception {
        assertBadRequest(action, "/groupName", null, "Member name not specified");
    }

    @Test
    public void testCreateGroupWritesPersistenceResult() throws Exception {
        ActionTestUtil.MemoryGroups store = new ActionTestUtil.MemoryGroups();
        Group returned = group("team");
        returned.description = "from persistence";
        store.addResult = returned;
        action.groupPersistence = store;
        ActionTestUtil.CapturingOutput out = output(action);

        ActionTestUtil.setRequest(action, null, group("team"));
        action.doGroupAction();

        assertEquals(1, store.added.size());
        assertEquals("team", store.added.get(0).getID().getName());
        assertEquals(200, out.code);
        assertEquals("application/xml", out.headers.get("Content-Type"));
        assertTrue(out.text().contains("from persistence"));
    }

    @Test
    public void testCreateGroupRejectsMemberWithNoRecognizedPrincipal() throws Exception {
        ActionTestUtil.MemoryGroups store = new ActionTestUtil.MemoryGroups();
        action.groupPersistence = store;
        User member = new User();
        member.getIdentities().add(new PosixPrincipal(1000));
        Group body = group("team");
        body.getUserMembers().add(member);
        ActionTestUtil.setRequest(action, null, body);

        try {
            action.doGroupAction();
            fail("expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("no recognized principal"));
        }
        assertTrue("group must not be saved", store.added.isEmpty());
    }

    @Test
    public void testAddGroupMember() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        action.resourceID = GMS;
        ActionTestUtil.setRequest(action, "/team/groupMembers/child", null);
        action.doGroupAction();

        assertEquals(1, store.modified.size());
        assertTrue(store.modified.get(0).getGroupMembers().contains(group("child")));
    }

    @Test
    public void testAddGroupToItself() throws Exception {
        stored("team");
        action.resourceID = GMS;
        ActionTestUtil.setRequest(action, "/team/groupMembers/team", null);
        try {
            action.doGroupAction();
            fail("expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("member of itself"));
        }
    }

    @Test
    public void testAddGroupMemberTwice() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        store.groups.get("team").getGroupMembers().add(group("child"));
        action.resourceID = GMS;
        ActionTestUtil.setRequest(action, "/team/groupMembers/child", null);
        try {
            action.doGroupAction();
            fail("expected GroupAlreadyExistsException");
        } catch (GroupAlreadyExistsException expected) {
            assertTrue(expected.getMessage().contains("child"));
        }
        assertTrue(store.modified.isEmpty());
    }

    @Test
    public void testAddUserMember() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        ActionTestUtil.setRequest(action, "/team/userMembers/carol", null);
        action.doGroupAction();

        assertEquals(1, store.modified.size());
        assertTrue(store.modified.get(0).getUserMembers().contains(httpUser("carol")));
    }

    @Test
    public void testAddUserMemberTwice() throws Exception {
        ActionTestUtil.MemoryGroups store = stored("team");
        store.groups.get("team").getUserMembers().add(httpUser("carol"));
        ActionTestUtil.setRequest(action, "/team/userMembers/carol", null);
        try {
            action.doGroupAction();
            fail("expected MemberAlreadyExistsException");
        } catch (MemberAlreadyExistsException expected) {
            assertTrue(store.modified.isEmpty());
        }
    }

    private ActionTestUtil.MemoryGroups stored(String name) {
        ActionTestUtil.MemoryGroups store = new ActionTestUtil.MemoryGroups();
        store.put(group(name));
        action.groupPersistence = store;
        return store;
    }
}
