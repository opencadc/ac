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
import ca.nrc.cadc.vosi.Availability;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Availability without a running LDAP server.
 */
public class ServiceAvailabilityTest {

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    @After
    public void restoreConfigDir() {
        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, GroupsConfigTest.TEST_CONFIG_DIR);
    }

    @Test
    public void testHeartbeat() {
        ServiceAvailability availability = new ServiceAvailability();
        availability.setAppName("gms");
        availability.setState("Offline");
        assertTrue(availability.heartbeat());
    }

    @Test
    public void testMissingLdapConfig() throws Exception {
        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, tmp.newFolder("empty").getAbsolutePath());
        Availability status = new ServiceAvailability().getStatus();
        assertFalse(status.isAvailable());
        assertTrue(status.note, status.note.contains("test failed"));
    }

    @Test
    public void testOffline() throws Exception {
        File dir = tmp.newFolder("config");
        File config = new File(dir, "ac-ldap-config.properties");
        Files.write(config.toPath(), offlineConfig().getBytes(StandardCharsets.UTF_8));
        System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, dir.getAbsolutePath());

        Availability status = new ServiceAvailability().getStatus();
        assertFalse(status.isAvailable());
        assertEquals("service is offline", status.note);
    }

    private static String offlineConfig() {
        StringBuilder sb = new StringBuilder();
        for (String prefix : new String[] {"readOnly", "readWrite", "unboundReadOnly"}) {
            sb.append(prefix).append(".servers = localhost\n");
            sb.append(prefix).append(".poolInitSize = 0\n");
            sb.append(prefix).append(".poolMaxSize = 0\n");
            sb.append(prefix).append(".poolPolicy = roundRobin\n");
            sb.append(prefix).append(".maxWait = 1\n");
            sb.append(prefix).append(".createIfNeeded = false\n");
        }
        sb.append("port = 636\n");
        sb.append("proxyUser = uid=proxy\n");
        sb.append("proxyPassword = secret\n");
        sb.append("usersDN = ou=Users\n");
        sb.append("userRequestsDN = ou=Requests\n");
        sb.append("groupsDN = ou=Groups\n");
        sb.append("adminGroupsDN = ou=Admins\n");
        return sb.toString();
    }
}
