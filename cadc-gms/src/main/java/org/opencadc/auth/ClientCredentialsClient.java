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
import ca.nrc.cadc.net.HttpPost;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.apache.log4j.Logger;
import org.json.JSONObject;

/**
 * OAuth2 client-credentials client for a registered OIDC relying party ({@code client_id} / {@code client_secret}).
 * Uses {@link OIDCClient} for issuer discovery only; obtains and caches access tokens in memory.
 */
public class ClientCredentialsClient {
    private static final Logger log = Logger.getLogger(ClientCredentialsClient.class);

    private static final String GRANT_TYPE = "grant_type";
    private static final String CLIENT_CREDENTIALS = "client_credentials";

    private final String clientId;
    private final String clientSecret;
    private final String audience;
    private final List<String> domains;
    private final OIDCClient oidcClient;

    private CachedToken cache;

    /**
     * @param clientId     OAuth2 client identifier
     * @param clientSecret OAuth2 client secret
     * @param issuer       OIDC issuer URI
     * @param audience     audience request parameter for the token endpoint
     * @param domains      internet domains where the returned token may be sent (see {@link AuthorizationToken})
     */
    public ClientCredentialsClient(
            final String clientId,
            final String clientSecret,
            final URI issuer,
            final String audience,
            final List<String> domains) {
        this.clientId = Objects.requireNonNull(clientId, "clientId required");
        this.clientSecret = Objects.requireNonNull(clientSecret, "clientSecret required");
        this.audience = Objects.requireNonNull(audience, "audience required");
        this.domains = List.copyOf(Objects.requireNonNull(domains, "domains required"));
        if (this.domains.isEmpty()) {
            throw new IllegalArgumentException("domains required");
        }
        this.oidcClient = new OIDCClient(Objects.requireNonNull(issuer, "issuer required"));
    }

    /**
     * Return a valid access token, refreshing from the issuer when the in-memory cache is empty or expired.
     */
    public synchronized AuthorizationToken getToken() throws Exception {
        if (cache != null && !cache.isExpired()) {
            return cache.authorizationToken;
        }
        cache = requestToken();
        return cache.authorizationToken;
    }

    /**
     * Discard the cached token so the next {@link #getToken()} performs a new token request.
     */
    public synchronized void invalidateToken() {
        cache = null;
    }

    private CachedToken requestToken() throws Exception {
        final URL tokenUrl = oidcClient.getTokenEndpoint();
        final Map<String, Object> form = new HashMap<>();
        form.put(GRANT_TYPE, CLIENT_CREDENTIALS);
        form.put("client_id", clientId);
        form.put("client_secret", clientSecret);
        form.put("audience", audience);

        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        log.debug("requesting client credentials token from " + tokenUrl);
        final HttpPost post = new HttpPost(tokenUrl, form, out);
        post.prepare();
        if (post.getThrowable() != null) {
            throw new IOException("token request failed", post.getThrowable());
        }
        final int code = post.getResponseCode();
        log.debug("token endpoint returned HTTP " + code);

        final String body = out.toString();
        final TokenResponse parsed = parseTokenResponse(body);
        final long obtainedAtMillis = System.currentTimeMillis();
        final AuthorizationToken token =
                toAuthorizationToken(parsed, domains, audience);
        return new CachedToken(token, obtainedAtMillis, parsed.expiresInSeconds);
    }

    static AuthorizationToken toAuthorizationToken(
            final TokenResponse parsed, final List<String> domains, final String audienceValue) {
        final AuthorizationToken token = new AuthorizationToken(parsed.tokenType, parsed.accessToken, domains);
        token.getAudience().add(audienceValue);
        return token;
    }

    static TokenResponse parseTokenResponse(final String jsonBody) throws IOException {
        final JSONObject doc = new JSONObject(jsonBody);
        if (doc.has("error")) {
            final String error = doc.optString("error", "unknown");
            final String description = doc.optString("error_description", "");
            throw new IOException(
                    "token error: " + error + (description.isEmpty() ? "" : " (" + description + ")"));
        }
        if (!doc.has("access_token")) {
            throw new IllegalStateException("token response missing access_token");
        }
        final String accessToken = doc.getString("access_token");
        final String tokenType = doc.optString("token_type", "Bearer");
        if (!doc.has("expires_in")) {
            throw new IllegalStateException("token response missing expires_in");
        }
        final int expiresIn = parseExpiresIn(doc.get("expires_in"));
        return new TokenResponse(accessToken, tokenType, expiresIn);
    }

    static int parseExpiresIn(final Object expiresIn) {
        if (expiresIn instanceof Number) {
            return ((Number) expiresIn).intValue();
        }
        if (expiresIn instanceof String) {
            try {
                return Integer.parseInt((String) expiresIn);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("invalid expires_in: " + expiresIn, e);
            }
        }
        throw new IllegalArgumentException("invalid expires_in type: " + expiresIn.getClass().getName());
    }

    static boolean isExpired(
            final long obtainedAtMillis, final int expiresInSeconds, final long nowMillis, final int skewSeconds) {
        final long lifetimeMillis = expiresInSeconds * 1000L;
        final long skewMillis = skewSeconds * 1000L;
        return nowMillis >= obtainedAtMillis + lifetimeMillis - skewMillis;
    }

    static final class TokenResponse {
        final String accessToken;
        final String tokenType;
        final int expiresInSeconds;

        TokenResponse(final String accessToken, final String tokenType, final int expiresInSeconds) {
            this.accessToken = accessToken;
            this.tokenType = tokenType;
            this.expiresInSeconds = expiresInSeconds;
        }
    }

    static final class CachedToken {
        static final int DEFAULT_EXPIRY_SKEW_SECONDS = 60;
        final AuthorizationToken authorizationToken;
        final long obtainedAtMillis;
        final int expiresInSeconds;

        CachedToken(final AuthorizationToken authorizationToken, final long obtainedAtMillis, final int expiresInSeconds) {
            this.authorizationToken = authorizationToken;
            this.obtainedAtMillis = obtainedAtMillis;
            this.expiresInSeconds = expiresInSeconds;
        }

        boolean isExpired() {
            return ClientCredentialsClient.isExpired(obtainedAtMillis, expiresInSeconds, System.currentTimeMillis(),
                    CachedToken.DEFAULT_EXPIRY_SKEW_SECONDS);
        }
    }
}