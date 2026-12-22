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
import ca.nrc.cadc.ac.Role;
import ca.nrc.cadc.ac.User;
import ca.nrc.cadc.ac.UserNotFoundException;
import ca.nrc.cadc.ac.server.GroupPersistence;
import ca.nrc.cadc.auth.HttpPrincipal;
import ca.nrc.cadc.net.TransientException;
import ca.nrc.cadc.rest.SyncInput;
import ca.nrc.cadc.rest.SyncOutput;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.AccessControlException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedSet;
import java.util.TreeMap;
import org.opencadc.auth.PosixGroup;

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Run the request checks of an action without a servlet container or LDAP.
 */
class ActionTestUtil {

    static final URI GMS = URI.create("ivo://opencadc.ca/gms");

    static Group group(String name) {
        return new Group(new GroupURI(GMS, name));
    }

    // set the request path and body (null for an empty body) of the action
    static void setRequest(AbstractAction action, String path, Group body) {
        action.setSyncInput(new SyncInput() {
            @Override
            public String getPath() {
                return path;
            }

            @Override
            public String getParameter(String name) {
                return null;
            }

            @Override
            public Object getContent(String name) {
                if (body == null) {
                    return GroupContentHandler.INLINE_ERROR_TAG.equals(name) ? "No inline content" : null;
                }
                return GroupContentHandler.INLINE_CONTENT_TAG.equals(name) ? body : null;
            }
        });
        action.setRequestInput();
    }

    static void assertBadRequest(AbstractAction action, String path, Group body, String expectedMessage)
            throws Exception {
        setRequest(action, path, body);
        try {
            action.doGroupAction();
            fail("expected IllegalArgumentException for path " + path);
        } catch (IllegalArgumentException expected) {
            assertTrue("unexpected message: " + expected.getMessage(),
                expected.getMessage().contains(expectedMessage));
        }
    }

    static User httpUser(String name) {
        User user = new User();
        user.getIdentities().add(new HttpPrincipal(name));
        return user;
    }

    static CapturingOutput output(AbstractAction action) {
        CapturingOutput out = new CapturingOutput();
        action.setSyncOutput(out);
        return out;
    }

    /**
     * Records status, headers, and body without a servlet response.
     */
    static final class CapturingOutput extends SyncOutput {
        int code = -1;
        final Map<String, String> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        final ByteArrayOutputStream body = new ByteArrayOutputStream();

        @Override
        public void setCode(int code) {
            this.code = code;
        }

        @Override
        public void setHeader(String key, Object value) {
            headers.put(key, value == null ? null : value.toString());
        }

        @Override
        public OutputStream getOutputStream() {
            return body;
        }

        String text() {
            return new String(body.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    /**
     * In-memory groups so action tests can run without LDAP.
     */
    static final class MemoryGroups implements GroupPersistence {
        final Map<String, Group> groups = new LinkedHashMap<>();
        final List<String> deleted = new ArrayList<>();
        final List<Group> modified = new ArrayList<>();
        final List<Group> added = new ArrayList<>();
        boolean permissionCheck;
        Collection<PosixGroup> names = new ArrayList<>();
        Group addResult;
        Group modifyResult;

        void put(Group group) {
            groups.put(group.getID().getName(), group);
        }

        @Override
        public void destroy() {
        }

        @Override
        public void checkAvailability() {
        }

        @Override
        public Collection<PosixGroup> getGroupNames() {
            return names;
        }

        @Override
        public Group getGroup(String groupID) throws GroupNotFoundException {
            return getGroup(groupID, true);
        }

        @Override
        public Group getGroup(String groupName, boolean doPermissionCheck) throws GroupNotFoundException {
            permissionCheck = doPermissionCheck;
            Group group = groups.get(groupName);
            if (group == null) {
                throw new GroupNotFoundException("not found: " + groupName);
            }
            return group;
        }

        @Override
        public Group addGroup(Group group)
                throws GroupAlreadyExistsException, TransientException, AccessControlException,
                UserNotFoundException, GroupNotFoundException {
            added.add(group);
            Group result = addResult != null ? addResult : group;
            groups.put(group.getID().getName(), result);
            return result;
        }

        @Override
        public void deleteGroup(String groupID) throws GroupNotFoundException {
            if (groups.remove(groupID) == null) {
                throw new GroupNotFoundException(groupID);
            }
            deleted.add(groupID);
        }

        @Override
        public Group modifyGroup(Group group) throws GroupNotFoundException {
            if (!groups.containsKey(group.getID().getName())) {
                throw new GroupNotFoundException(group.getID().getName());
            }
            modified.add(group);
            Group result = modifyResult != null ? modifyResult : group;
            groups.put(group.getID().getName(), result);
            return result;
        }

        @Override
        public Collection<Group> getGroups(Role role, String groupID) {
            throw new UnsupportedOperationException();
        }

        @Override
        public SortedSet<String> getMemberEmailsForGroup(String groupName) {
            throw new UnsupportedOperationException();
        }
    }
}
