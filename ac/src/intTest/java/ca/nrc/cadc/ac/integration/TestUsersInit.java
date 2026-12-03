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

package ca.nrc.cadc.ac.integration;

import ca.nrc.cadc.ac.client.UserClient;
import ca.nrc.cadc.auth.HttpPrincipal;
import ca.nrc.cadc.util.Log4jInit;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPConnection;
import java.net.URI;
import java.security.PrivilegedExceptionAction;
import java.util.List;
import java.util.Set;
import javax.security.auth.Subject;
import javax.security.auth.x500.X500Principal;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Checks that the int test users in UsersInit.LDIF_FILE are present in LDAP (adding them
 * if needed) and resolvable by ac through their X509 identity.
 */
public class TestUsersInit {
    private static final Logger log = Logger.getLogger(TestUsersInit.class);

    private static final String LDAP_USERNAME_ATTR = "cn";
    private static final String LDAP_X500_ATTR = "distinguishedName";

    static {
        Log4jInit.setLevel("ca.nrc.cadc.ac", Level.INFO);
    }

    @BeforeClass
    public static void setup() {
        Assume.assumeTrue(UsersInit.LDAP_URL_PROP + " not set", UsersInit.isEnabled());
        List<String> added = UsersInit.init();
        log.info("test users added: " + added);
    }

    @Test
    public void testUsersInLdap() throws Exception {
        List<Entry> expected = UsersInit.readEntries();
        Assert.assertFalse("no users in " + UsersInit.LDIF_FILE, expected.isEmpty());
        try (LDAPConnection conn = UsersInit.connect()) {
            for (Entry e : expected) {
                Assert.assertNotNull("missing in LDAP: " + e.getDN(), conn.getEntry(e.getDN(), "1.1"));
            }
        }
    }

    @Test
    public void testUsersResolvedByAc() throws Exception {
        Subject privSubject = ConfigUsers.getInstance().getPrivSubject();
        UserClient client = new UserClient(new URI(ConfigUsers.AC_SERVICE_ID));
        for (Entry e : UsersInit.readEntries()) {
            final String username = e.getAttributeValue(LDAP_USERNAME_ATTR);
            final String dn = e.getAttributeValue(LDAP_X500_ATTR);
            if (dn == null) {
                continue; // not a user entry
            }
            Subject.doAs(privSubject, (PrivilegedExceptionAction<Object>) () -> {
                Subject s = new Subject();
                s.getPrincipals().add(new X500Principal(dn));
                client.augmentSubject(s);
                Set<HttpPrincipal> http = s.getPrincipals(HttpPrincipal.class);
                Assert.assertEquals("username for " + dn, 1, http.size());
                Assert.assertEquals("username for " + dn, username, http.iterator().next().getName());
                return null;
            });
        }
    }
}
