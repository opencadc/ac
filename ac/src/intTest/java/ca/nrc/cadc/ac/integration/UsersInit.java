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

import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.LDAPURL;
import com.unboundid.ldap.sdk.Modification;
import com.unboundid.ldap.sdk.ModificationType;
import com.unboundid.ldap.sdk.SearchResultEntry;
import com.unboundid.ldap.sdk.SearchScope;
import com.unboundid.ldif.LDIFException;
import com.unboundid.ldif.LDIFReader;
import com.unboundid.util.ssl.SSLUtil;
import com.unboundid.util.ssl.TrustAllTrustManager;
import java.io.IOException;
import java.io.InputStream;
import java.net.PasswordAuthentication;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.apache.log4j.Logger;

/**
 * Initializes the ac backend LDAP with the int test users in int-test-users.ldif (users that
 * already exist are left untouched). The ac REST API cannot create users with both a username
 * and an X509 identity, so the entries are written to LDAP directly.
 *
 * Only enabled when the LDAP URL system property is set, e.g.
 * <pre>
 *   gradle intTest -Dca.nrc.cadc.ac.integration.ldapURL=ldap://localhost:3389
 * </pre>
 * Optional: ca.nrc.cadc.ac.integration.ldapBindDN (default: cn=Directory Manager) and
 * ca.nrc.cadc.ac.integration.ldapBindPassword (default: the cadc-ldap-dev image password).
 *
 * @author adriand
 */
public final class UsersInit {
    private static final Logger log = Logger.getLogger(UsersInit.class);

    public static final String LDIF_FILE = "int-test-users.ldif";

    private static final String PROP_PREFIX = UsersInit.class.getPackage().getName();
    public static final String LDAP_URL_PROP = PROP_PREFIX + ".ldapURL";
    public static final String LDAP_BIND_DN_PROP = PROP_PREFIX + ".ldapBindDN";
    public static final String LDAP_BIND_PASSWORD_PROP = PROP_PREFIX + ".ldapBindPassword";

    private static final String LDAP_USERNAME_ATTR = "cn";
    private static final String LDAP_PASSWORD_ATTR = "userPassword";
    private static final String LDAP_NSACCOUNTLOCK_ATTR = "nsaccountlock";
    private static final String LDAP_X500_ATTR = "distinguishedName";

    // ac tree in cadc-ldap-dev (ac-ldap-config.properties)
    public static final String BASE_DN = "ou=ds,dc=canfar,dc=net";
    public static final String USERS_DN = "ou=Users," + BASE_DN;
    public static final String USER_REQUESTS_DN = "ou=UserRequests," + BASE_DN;
    public static final String GROUPS_DN = "ou=Groups," + BASE_DN;

    private static final String DEFAULT_BIND_DN = "cn=Directory Manager";
    private static final String DEFAULT_BIND_PASSWORD = "pw-dm";

    private static List<String> added;

    private UsersInit() {
    }

    public static boolean isEnabled() {
        return System.getProperty(LDAP_URL_PROP) != null;
    }

    /**
     * Add the users in LDIF_FILE that do not exist yet. Runs at most once per JVM and is a no-op
     * when not enabled.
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
                    log.info("added test user: " + entry.getDN());
                } else if (entry.hasAttribute(LDAP_PASSWORD_ATTR)) {
                    // keep the password known to the tests
                    conn.modify(entry.getDN(), new Modification(ModificationType.REPLACE, LDAP_PASSWORD_ATTR,
                        entry.getAttributeValue(LDAP_PASSWORD_ATTR)));
                    log.info("test user exists, password reset: " + entry.getDN());
                } else {
                    log.debug("test user exists: " + entry.getDN());
                }
            }
        } catch (LDAPException | GeneralSecurityException | IOException | LDIFException ex) {
            throw new IllegalStateException("failed to init test users from " + LDIF_FILE, ex);
        }
        added = Collections.unmodifiableList(ret);
        return added;
    }

    /**
     * Get the username/password of the first user in LDIF_FILE with a userPassword, after
     * making sure the users are initialized.
     *
     * @return login credentials or null if not enabled or no user has a password
     */
    public static PasswordAuthentication getLoginUser() {
        if (!isEnabled()) {
            return null;
        }
        init();
        try {
            for (Entry entry : readEntries()) {
                String password = entry.getAttributeValue(LDAP_PASSWORD_ATTR);
                if (password != null) {
                    return new PasswordAuthentication(entry.getAttributeValue(LDAP_USERNAME_ATTR),
                        password.toCharArray());
                }
            }
        } catch (IOException | LDIFException ex) {
            throw new IllegalStateException("failed to read " + LDIF_FILE, ex);
        }
        return null;
    }

    /**
     * Find the entries named name (cn) in the ac tree: users, user requests and groups.
     *
     * @param name username or group name
     * @param attributes attributes to return
     * @return matching entries
     */
    public static List<SearchResultEntry> findByName(String name, String... attributes) {
        try (LDAPConnection conn = connect()) {
            return conn.search(BASE_DN, SearchScope.SUB, Filter.createEqualityFilter(LDAP_USERNAME_ATTR, name),
                attributes).getSearchEntries();
        } catch (LDAPException | GeneralSecurityException ex) {
            throw new IllegalStateException("failed to search for " + name, ex);
        }
    }

    /**
     * Delete the pending user request for username and its (locked) personal group. Active users
     * and groups with the same name are left untouched. The ac API cannot delete user requests.
     *
     * @param username username in the user request
     * @return DNs of the deleted entries
     */
    public static List<String> deleteUserRequest(String username) {
        List<String> ret = new ArrayList<>();
        try (LDAPConnection conn = connect()) {
            Filter byName = Filter.createEqualityFilter(LDAP_USERNAME_ATTR, username);
            Filter lockedGroup = Filter.createANDFilter(byName,
                Filter.createEqualityFilter(LDAP_NSACCOUNTLOCK_ATTR, "true"));
            List<SearchResultEntry> entries = new ArrayList<>();
            entries.addAll(conn.search(USER_REQUESTS_DN, SearchScope.ONE, byName, "1.1").getSearchEntries());
            entries.addAll(conn.search(GROUPS_DN, SearchScope.ONE, lockedGroup, "1.1").getSearchEntries());
            for (SearchResultEntry e : entries) {
                conn.delete(e.getDN());
                ret.add(e.getDN());
                log.info("deleted: " + e.getDN());
            }
        } catch (LDAPException | GeneralSecurityException ex) {
            throw new IllegalStateException("failed to delete user request " + username, ex);
        }
        return ret;
    }

    /**
     * Delete the active user with the X509 distinguished name dn, if any.
     *
     * @param dn X509 distinguished name of the user
     * @return DNs of the deleted entries
     */
    public static List<String> deleteUserByX500(String dn) {
        List<String> ret = new ArrayList<>();
        try (LDAPConnection conn = connect()) {
            for (SearchResultEntry e : conn.search(USERS_DN, SearchScope.ONE,
                Filter.createEqualityFilter(LDAP_X500_ATTR, dn), "1.1").getSearchEntries()) {
                conn.delete(e.getDN());
                ret.add(e.getDN());
                log.info("deleted: " + e.getDN());
            }
        } catch (LDAPException | GeneralSecurityException ex) {
            throw new IllegalStateException("failed to delete user " + dn, ex);
        }
        return ret;
    }

    public static List<Entry> readEntries() throws IOException, LDIFException {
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

    public static LDAPConnection connect() throws LDAPException, GeneralSecurityException {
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
