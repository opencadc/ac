/*
 ************************************************************************
 ****  C A N A D I A N   A S T R O N O M Y   D A T A   C E N T R E  *****
 *
 * (c) 2026.                            (c) 2026.
 * National Research Council            Conseil national de recherches
 * Ottawa, Canada, K1A 0R6              Ottawa, Canada, K1A 0R6
 * All rights reserved                  Tous droits reserves
 *
 * NRC disclaims any warranties         Le CNRC denie toute garantie
 * expressed, implied, or statu-        enoncee, implicite ou legale,
 * tory, of any kind with respect       de quelque nature que se soit,
 * to the software, including           concernant le logiciel, y com-
 * without limitation any war-          pris sans restriction toute
 * ranty of merchantability or          garantie de valeur marchande
 * fitness for a particular pur-        ou de pertinence pour un usage
 * pose.  NRC shall not be liable       particulier.  Le CNRC ne
 * in any event for any damages,        pourra en aucun cas etre tenu
 * whether direct or indirect,          responsable de tout dommage,
 * special or general, consequen-       direct ou indirect, particul-
 * tial or incidental, arising          ier ou general, accessoire ou
 * from the use of the software.        fortuit, resultant de l'utili-
 *                                      sation du logiciel.
 *
 ****  C A N A D I A N   A S T R O N O M Y   D A T A   C E N T R E  *****
 ************************************************************************
 */
package org.opencadc.gms;

import ca.nrc.cadc.ac.server.PluginFactory;
import ca.nrc.cadc.ac.server.ldap.LdapConfig;
import ca.nrc.cadc.ac.server.ldap.LdapConfig.SystemState;
import ca.nrc.cadc.auth.AuthMethod;
import ca.nrc.cadc.net.TransientException;
import ca.nrc.cadc.reg.Standards;
import ca.nrc.cadc.reg.client.LocalAuthority;
import ca.nrc.cadc.reg.client.RegistryClient;
import ca.nrc.cadc.vosi.Availability;
import ca.nrc.cadc.vosi.AvailabilityPlugin;
import ca.nrc.cadc.vosi.avail.CheckCertificate;
import ca.nrc.cadc.vosi.avail.CheckException;
import ca.nrc.cadc.vosi.avail.CheckResource;
import ca.nrc.cadc.vosi.avail.CheckWebService;
import java.io.File;
import java.net.URI;
import java.net.URL;
import java.util.NoSuchElementException;
import org.apache.log4j.Logger;

public class ServiceAvailability implements AvailabilityPlugin {
    private static final Logger log = Logger.getLogger(ServiceAvailability.class);

    private static final File AAI_PEM_FILE = new File(System.getProperty("user.home") + "/.ssl/cadcproxy.pem");

    @Override
    public void setAppName(String appName) {
        // no op
    }

    @Override
    public boolean heartbeat() {
        return true;
    }

    public Availability getStatus() {
        String note = "service is accepting requests";
        try {
            LdapConfig ldapConfig = LdapConfig.getLdapConfig();
            if (ldapConfig.getSystemState().equals(SystemState.OFFLINE)) {
                note = "service is offline";
                return new Availability(false, note);
            }

            checkLdap();
            
            if (ldapConfig.getSystemState().equals(SystemState.READONLY)) {
                note = "service is in read-only mode";
                return new Availability(false, note);
            }
            
            note += "; " + getPoolStats();
            return new Availability(true, note);
            
        } catch (CheckException ce) {
            // tests determined that the resource is not working
            note = ce.getMessage();
            return new Availability(false, note);
        } catch (Throwable t) {
            log.error("test failed", t);
            note = "test failed, reason: " + t;
            return new Availability(false, note);
        }
    }

    @Override
    public void setState(String string) {
        // No state changes supported
    }

    private String getPoolStats() throws TransientException {
        PluginFactory factory = new PluginFactory();
        GroupPersistenceImpl upi = (GroupPersistenceImpl) factory.createGroupPersistence();
        return upi.getPoolStatistics();
    }
    
    private void checkLdap() throws Exception {
        try {
            // augment a subject
            log.debug("Start check LDAP");
            RegistryClient reg = new RegistryClient();
            LocalAuthority localAuthority = new LocalAuthority();
            URI usersURI = null;
            try {
                usersURI = localAuthority.getServiceURI(Standards.UMS_USERS_01.toString());
                URL url = reg.getServiceURL(usersURI, Standards.VOSI_AVAILABILITY, AuthMethod.ANON);
                if (url != null) {
                    CheckResource checkResource = new CheckWebService(url);
                    checkResource.check();
                } else {
                    log.debug("check skipped: " + usersURI + " does not provide " + Standards.VOSI_AVAILABILITY);
                }
            } catch (NoSuchElementException ex) {
                log.debug("not configured: " + Standards.UMS_USERS_01);
            }

            if (usersURI != null) {
                if (AAI_PEM_FILE.exists() && AAI_PEM_FILE.canRead()) {
                    // check for a certificate needed to perform network A&A ops
                    CheckCertificate checkCert = new CheckCertificate(AAI_PEM_FILE);
                    checkCert.check();
                } else {
                    log.debug("AAI cert not found or unreadable");
                }
            }

            PluginFactory factory = new PluginFactory();
            factory.createGroupPersistence().checkAvailability();
        } catch (Exception ex) {
            StringBuilder sb = new StringBuilder();
            // strip IllegalStateException
            if (ex.getCause() == null) {
                sb.append("LDAP test query failed - EXCEPTION: " + ex);
                throw new CheckException(sb.toString());
            }
            Throwable t = ex.getCause();
            sb.append("LDAP test query failed - CAUSE: " + t);
            while (t.getCause() != null) {
                t = t.getCause();
                sb.append("\nCAUSE: " + t);
            }
            throw new CheckException(sb.toString());
        }
        
        

    }
}
