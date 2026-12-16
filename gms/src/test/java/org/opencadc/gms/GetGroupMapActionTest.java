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

import ca.nrc.cadc.ac.server.ldap.ConnectionPools;
import ca.nrc.cadc.ac.server.ldap.LdapPersistence;
import ca.nrc.cadc.net.HttpTransfer;
import ca.nrc.cadc.rest.SyncInput;
import ca.nrc.cadc.util.Log4jInit;
import ca.nrc.cadc.util.PropertiesReader;
import java.net.URI;
import java.security.AccessControlException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import javax.naming.Context;
import javax.naming.InitialContext;
import org.apache.log4j.Level;
import org.junit.BeforeClass;
import org.junit.Test;
import org.opencadc.auth.PosixGroup;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * GET group-map query checks and both response formats, without LDAP.
 */
public class GetGroupMapActionTest {

    @BeforeClass
    public static void beforeClass() throws Exception {
        Log4jInit.setLevel("org.opencadc.gms", Level.INFO);
        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, GroupsConfigTest.TEST_CONFIG_DIR);
        System.setProperty(Context.INITIAL_CONTEXT_FACTORY, TestContextFactory.class.getName());
        LdapPersistence.POOL_CHECK_INTERVAL_MILLESCONDS = -1;
        new InitialContext().bind(ConnectionPools.class.getName(), new ConnectionPools(new HashMap<>(), null));
    }

    @Test
    public void testPlainAndTsvFormats() throws Exception {
        StubPersistence persistence = persistence(
            new PosixGroup(10, new GroupURI(URI.create("ivo://opencadc.ca/gms"), "alpha")),
            new PosixGroup(20, new GroupURI(URI.create("ivo://opencadc.ca/gms"), "beta")));

        ActionTestUtil.CapturingOutput plain = run(persistence, null, null, null);
        assertEquals(200, plain.code);
        assertEquals("text/plain", plain.headers.get(HttpTransfer.CONTENT_TYPE));
        String nl = System.lineSeparator();
        assertEquals("alpha:x:10:" + nl + "beta:x:20:" + nl, plain.text());
        assertNull(persistence.names);
        assertNull(persistence.gids);

        ActionTestUtil.CapturingOutput tsv = run(persistence,
            Collections.singletonList("ivo://opencadc.ca/gms?alpha"),
            Arrays.asList("10", "20"),
            GetGroupMapAction.CONTENT_TYPE_TSV);
        assertEquals(GetGroupMapAction.CONTENT_TYPE_TSV, tsv.headers.get(HttpTransfer.CONTENT_TYPE));
        assertEquals("ivo://opencadc.ca/gms?alpha\t10" + nl + "ivo://opencadc.ca/gms?beta\t20" + nl, tsv.text());
        assertEquals(Collections.singletonList("alpha"), persistence.names);
        assertEquals(Arrays.asList(10, 20), persistence.gids);
    }

    @Test
    public void testAcceptWithParametersIsPlainText() throws Exception {
        StubPersistence persistence = persistence(
            new PosixGroup(10, new GroupURI(URI.create("ivo://opencadc.ca/gms"), "alpha")));
        ActionTestUtil.CapturingOutput out = run(persistence, null, null,
            GetGroupMapAction.CONTENT_TYPE_TSV + "; charset=utf-8");
        assertEquals("text/plain", out.headers.get(HttpTransfer.CONTENT_TYPE));
        assertTrue(out.text().startsWith("alpha:x:10:"));
    }

    @Test
    public void testInvalidGroupParameters() throws Exception {
        for (String group : new String[] {
            "not a uri",
            "ivo://opencadc.ca/gms?bad name",
            "ivo://opencadc.ca/gms?bad*name",
            "ivo://other.org/gms?foo"}) {
            StubPersistence persistence = persistence();
            try {
                run(persistence, Collections.singletonList(group), null, null);
                fail("expected IllegalArgumentException for " + group);
            } catch (IllegalArgumentException expected) {
                assertTrue(group + ": " + expected.getMessage(),
                    expected.getMessage().contains("invalid group"));
                assertNull("persistence must not be queried", persistence.names);
            }
        }
    }

    @Test
    public void testInvalidGid() throws Exception {
        for (String gid : new String[] {"abc", "", "1.5"}) {
            StubPersistence persistence = persistence();
            try {
                run(persistence, null, Collections.singletonList(gid), null);
                fail("expected IllegalArgumentException for gid " + gid);
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("invalid gid"));
                assertTrue(expected.getCause() instanceof NumberFormatException);
                assertNull(persistence.gids);
            }
        }
    }

    private static ActionTestUtil.CapturingOutput run(StubPersistence persistence, List<String> groups,
            List<String> gids, String accept) throws Exception {
        MapAction action = new MapAction(persistence);
        ActionTestUtil.CapturingOutput out = new ActionTestUtil.CapturingOutput();
        action.setSyncOutput(out);
        action.setSyncInput(new SyncInput() {
            @Override
            public List<String> getParameters(String name) {
                if ("group".equals(name)) {
                    return groups;
                }
                if ("gid".equals(name)) {
                    return gids;
                }
                return null;
            }

            @Override
            public String getHeader(String name) {
                return "accept".equals(name) ? accept : null;
            }
        });
        action.doAction();
        return out;
    }

    private static StubPersistence persistence(PosixGroup... groups) {
        StubPersistence persistence = new StubPersistence();
        persistence.result.addAll(Arrays.asList(groups));
        return persistence;
    }

    private static class MapAction extends GetGroupMapAction {
        private final StubPersistence persistence;

        MapAction(StubPersistence persistence) {
            this.persistence = persistence;
        }

        @Override
        GroupPersistenceImpl createGroupPersistence() {
            return persistence;
        }
    }

    private static class StubPersistence extends GroupPersistenceImpl {
        final List<PosixGroup> result = new ArrayList<>();
        List<String> names;
        List<Integer> gids;

        @Override
        public Collection<PosixGroup> getGroupNames(List<String> groupNameSubset, List<Integer> gidSubset)
                throws AccessControlException {
            this.names = groupNameSubset;
            this.gids = gidSubset;
            return result;
        }
    }
}
