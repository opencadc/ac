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

import ca.nrc.cadc.util.PropertiesReader;
import java.io.File;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import javax.security.auth.Subject;
import javax.security.auth.x500.X500Principal;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class GroupsConfigTest {

    static final String TEST_CONFIG_DIR = "build/resources/test/config";

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    @Before
    public void setUp() {
        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, TEST_CONFIG_DIR);
    }

    @After
    public void tearDown() {
        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, TEST_CONFIG_DIR);
    }

    @Test
    public void testConfig() {
        GroupsConfig config = new GroupsConfig();
        assertEquals(URI.create("ivo://opencadc.ca/gms"), config.getResourceID());

        List<Subject> readUsers = config.getReadUsers();
        assertEquals("read users", 2, readUsers.size());
        assertEquals(new X500Principal("CN=reader,OU=cadc,O=hia,C=ca"),
            readUsers.get(0).getPrincipals(X500Principal.class).iterator().next());
        assertEquals(new X500Principal("CN=other reader,OU=cadc,O=hia,C=ca"),
            readUsers.get(1).getPrincipals(X500Principal.class).iterator().next());
    }

    @Test
    public void testNoReadUsers() throws Exception {
        useConfig(GroupsConfig.RESOURCE_ID + " = ivo://opencadc.ca/gms\n");
        assertTrue(new GroupsConfig().getReadUsers().isEmpty());
    }

    @Test
    public void testMissingResourceID() throws Exception {
        useConfig(GroupsConfig.READ_USERS + " = CN=reader,OU=cadc,O=hia,C=ca\n");
        try {
            new GroupsConfig();
            fail("expected RuntimeException for missing " + GroupsConfig.RESOURCE_ID);
        } catch (RuntimeException expected) {
            assertTrue(expected.getMessage().contains(GroupsConfig.RESOURCE_ID));
        }
    }

    private void useConfig(String content) throws Exception {
        File dir = tmp.newFolder("config");
        Files.write(new File(dir, "gms.properties").toPath(), content.getBytes(StandardCharsets.UTF_8));
        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, dir.getAbsolutePath());
    }
}
