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

package org.opencadc.auth;

import ca.nrc.cadc.auth.AuthorizationToken;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.URI;
import java.util.List;
import org.json.JSONObject;
import org.junit.Assert;
import org.junit.Test;

public class ClientCredentialsClientTest {

    private static ClientCredentialsClient newClient() {
        return new ClientCredentialsClient(
                "id",
                "secret",
                URI.create("https://issuer.example/ac"),
                "https://api.example/resource",
                List.of("api.example"));
    }

    @Test
    public void testParseTokenResponse() throws Exception {
        final String json = "{"
                + "\"access_token\":\"abc\","
                + "\"token_type\":\"Bearer\","
                + "\"expires_in\":300"
                + "}";
        final ClientCredentialsClient.TokenResponse r = ClientCredentialsClient.parseTokenResponse(json);
        Assert.assertEquals("abc", r.accessToken);
        Assert.assertEquals("Bearer", r.tokenType);
        Assert.assertEquals(300, r.expiresInSeconds);
    }

    @Test
    public void testParseTokenResponseStringExpiresIn() throws Exception {
        final String json = "{\"access_token\":\"x\",\"expires_in\":\"120\"}";
        final ClientCredentialsClient.TokenResponse r = ClientCredentialsClient.parseTokenResponse(json);
        Assert.assertEquals(120, r.expiresInSeconds);
        Assert.assertEquals("Bearer", r.tokenType);
    }

    @Test
    public void testParseTokenResponseOAuthError() {
        try {
            ClientCredentialsClient.parseTokenResponse("{\"error\":\"invalid_client\"}");
            Assert.fail("expected ClientCredentialsException");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("invalid_client"));
        }
    }

    @Test
    public void testParseTokenResponseMissingExpiresIn() throws Exception {
        try {
            ClientCredentialsClient.parseTokenResponse("{\"access_token\":\"x\"}");
            Assert.fail("expected ClientCredentialsException");
        } catch (IllegalStateException expected) {
            Assert.assertTrue(expected.getMessage().contains("expires_in"));
        }
    }

    @Test
    public void testIsExpiredWithSkew() {
        final long obtained = 1_000_000L;
        final int expiresIn = 300;
        final int skew = 60;
        Assert.assertFalse(ClientCredentialsClient.isExpired(obtained, expiresIn, obtained + 200_000L, skew));
        Assert.assertTrue(ClientCredentialsClient.isExpired(obtained, expiresIn, obtained + 250_000L, skew));
    }

    @Test
    public void testToAuthorizationToken() {
        final ClientCredentialsClient.TokenResponse r =
                new ClientCredentialsClient.TokenResponse("tok", "Bearer", 60);
        final AuthorizationToken at =
                ClientCredentialsClient.toAuthorizationToken(r, List.of("svc.example"), "aud-value");
        Assert.assertEquals("tok", at.getCredentials());
        Assert.assertEquals(List.of("aud-value"), at.getAudience());
        Assert.assertEquals(List.of("svc.example"), at.getDomains());
    }

    @Test
    public void testAssertClientSecretPostSupported() {
        final JSONObject ok = new JSONObject();
        ok.put(OIDCClient.TOKEN_ENDPOINT_AUTH_METHODS_KEY,
                new org.json.JSONArray().put(OIDCClient.CLIENT_SECRET_POST));
        OIDCClient.assertClientSecretPostSupported(ok);

        final JSONObject missing = new JSONObject();
        OIDCClient.assertClientSecretPostSupported(missing);
    }

    @Test(expected = UnsupportedOperationException.class)
    public void testAssertClientSecretPostNotSupported() {
        final JSONObject bad = new JSONObject();
        bad.put(OIDCClient.TOKEN_ENDPOINT_AUTH_METHODS_KEY, new org.json.JSONArray().put("client_secret_basic"));
        OIDCClient.assertClientSecretPostSupported(bad);
    }

    @Test
    public void testGetTokenUsesNonExpiredCache() throws Exception {
        final ClientCredentialsClient client = newClient();
        final AuthorizationToken cached =
                new AuthorizationToken("Bearer", "cached-token", List.of("api.example"));
        cached.getAudience().add("https://api.example/resource");
        final ClientCredentialsClient.CachedToken entry =
                new ClientCredentialsClient.CachedToken(cached, System.currentTimeMillis(), 3600);
        setCache(client, entry);

        final AuthorizationToken result = client.getToken();
        Assert.assertSame(cached, result);
        Assert.assertEquals("cached-token", result.getCredentials());
    }

    @Test
    public void testInvalidateToken() throws Exception {
        final ClientCredentialsClient client = newClient();
        final AuthorizationToken cached = new AuthorizationToken("Bearer", "t", List.of("api.example"));
        setCache(client, new ClientCredentialsClient.CachedToken(cached, System.currentTimeMillis(), 3600));
        client.invalidateToken();
        Assert.assertNull(getCache(client));
    }

    private static void setCache(final ClientCredentialsClient client,
            final ClientCredentialsClient.CachedToken entry) throws Exception {
        final Field f = ClientCredentialsClient.class.getDeclaredField("cache");
        f.setAccessible(true);
        f.set(client, entry);
    }

    private static Object getCache(final ClientCredentialsClient client) throws Exception {
        final Field f = ClientCredentialsClient.class.getDeclaredField("cache");
        f.setAccessible(true);
        return f.get(client);
    }
}