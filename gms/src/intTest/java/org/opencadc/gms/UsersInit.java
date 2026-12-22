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

import com.unboundid.ldap.sdk.DN;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.LDAPURL;
import com.unboundid.ldap.sdk.Modification;
import com.unboundid.ldap.sdk.ModificationType;
import com.unboundid.ldap.sdk.RDN;
import com.unboundid.ldif.LDIFException;
import com.unboundid.ldif.LDIFReader;
import com.unboundid.util.ssl.SSLUtil;
import com.unboundid.util.ssl.TrustAllTrustManager;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.apache.log4j.Logger;

/**
 * Initializes the ac/gms backend LDAP with the users and groups in int-test-users.ldif (entries
 * that already exist are left untouched, except that a userPassword in the LDIF is written so
 * login tests have a known password). The entries are written to LDAP directly because the
 * ac REST API cannot create users with both a username and an X509 identity.
 *
 * Only enabled when the LDAP URL system property is set, e.g.
 * <pre>
 *   gradle intTest -DldapURL=ldap://localhost:3389
 * </pre>
 * Optional: ldapBindDN (default: cn=Directory Manager) and
 * ldapBindPassword (default: the cadc-ldap-dev image password).
 * The same property names are used by the ac integration tests.
 */
public final class UsersInit {
    private static final Logger log = Logger.getLogger(UsersInit.class);

    public static final String LDIF_FILE = "int-test-users.ldif";

    public static final String LDAP_URL_PROP = "ldapURL";
    public static final String LDAP_BIND_DN_PROP = "ldapBindDN";
    public static final String LDAP_BIND_PASSWORD_PROP = "ldapBindPassword";

    private static final String LDAP_PASSWORD_ATTR = "userPassword";

    // ac tree in cadc-ldap-dev (ac-ldap-config.properties)
    public static final String BASE_DN = "ou=ds,dc=canfar,dc=net";
    public static final String GROUPS_DN = "ou=Groups," + BASE_DN;
    public static final String ADMIN_GROUPS_DN = "ou=AdminGroups," + BASE_DN;

    private static final String DEFAULT_BIND_DN = "cn=Directory Manager";
    private static final String DEFAULT_BIND_PASSWORD = "pw-dm";

    private static List<String> added;

    private UsersInit() {
    }

    public static boolean isEnabled() {
        return System.getProperty(LDAP_URL_PROP) != null;
    }

    /**
     * Add the entries in LDIF_FILE that do not exist yet, and reset userPassword when the LDIF
     * provides one. Runs at most once per JVM and is a no-op when not enabled.
     *
     * @return DNs of the entries added (empty if they all existed already or not enabled)
     */
    public static synchronized List<String> init() {
        if (added != null) {
            return added;
        }
        if (!isEnabled()) {
            log.debug("test users init disabled: " + LDAP_URL_PROP + " not set");
            added = Collections.emptyList();
            return added;
        }

        List<String> ret = new ArrayList<>();
        try (LDAPConnection conn = connect()) {
            for (Entry entry : readEntries()) {
                if (conn.getEntry(entry.getDN(), "1.1") == null) {
                    conn.add(entry);
                    ret.add(entry.getDN());
                    log.info("added test entry: " + entry.getDN());
                } else if (entry.hasAttribute(LDAP_PASSWORD_ATTR)) {
                    // keep the password known to the tests
                    conn.modify(entry.getDN(), new Modification(ModificationType.REPLACE, LDAP_PASSWORD_ATTR,
                        entry.getAttributeValue(LDAP_PASSWORD_ATTR)));
                    log.info("test user exists, password reset: " + entry.getDN());
                } else {
                    log.debug("test entry exists: " + entry.getDN());
                }
            }
        } catch (LDAPException | GeneralSecurityException | IOException | LDIFException ex) {
            throw new IllegalStateException("failed to init test users from " + LDIF_FILE, ex);
        }
        added = Collections.unmodifiableList(ret);
        return added;
    }

    /**
     * Remove a group from LDAP (gms only marks deleted groups as locked). No-op when not enabled.
     *
     * @param name group name
     * @return DNs of the deleted entries
     */
    public static List<String> purgeGroup(String name) {
        if (!isEnabled()) {
            return Collections.emptyList();
        }
        List<String> ret = new ArrayList<>();
        try (LDAPConnection conn = connect()) {
            for (String parent : new String[] {GROUPS_DN, ADMIN_GROUPS_DN}) {
                String dn = new DN(new RDN("cn", name), new DN(parent)).toString();
                if (conn.getEntry(dn, "1.1") != null) {
                    conn.delete(dn);
                    ret.add(dn);
                    log.debug("purged: " + dn);
                }
            }
        } catch (LDAPException | GeneralSecurityException ex) {
            throw new IllegalStateException("failed to purge group " + name, ex);
        }
        return ret;
    }

    static List<Entry> readEntries() throws IOException, LDIFException {
        InputStream in = UsersInit.class.getClassLoader().getResourceAsStream(LDIF_FILE);
        if (in == null) {
            throw new IOException("resource not found: " + LDIF_FILE);
        }
        List<Entry> ret = new ArrayList<>();
        try (LDIFReader reader = new LDIFReader(in)) {
            Entry entry;
            while ((entry = reader.readEntry()) != null) {
                ret.add(entry);
            }
        }
        return ret;
    }

    static LDAPConnection connect() throws LDAPException, GeneralSecurityException {
        LDAPURL url = new LDAPURL(System.getProperty(LDAP_URL_PROP));
        String bindDN = System.getProperty(LDAP_BIND_DN_PROP, DEFAULT_BIND_DN);
        String bindPassword = System.getProperty(LDAP_BIND_PASSWORD_PROP, DEFAULT_BIND_PASSWORD);
        if ("ldaps".equalsIgnoreCase(url.getScheme())) {
            // dev LDAP uses a self-signed server cert
            SSLUtil sslUtil = new SSLUtil(new TrustAllTrustManager());
            return new LDAPConnection(sslUtil.createSSLSocketFactory(), url.getHost(), url.getPort(),
                bindDN, bindPassword);
        }
        return new LDAPConnection(url.getHost(), url.getPort(), bindDN, bindPassword);
    }
}
