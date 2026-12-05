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
 *  $Revision: 4 $
 *
 ************************************************************************
 */

package org.opencadc.gms;

import ca.nrc.cadc.ac.Group;
import ca.nrc.cadc.ac.GroupNotFoundException;
import ca.nrc.cadc.ac.User;
import ca.nrc.cadc.ac.UserNotFoundException;
import ca.nrc.cadc.ac.WriterException;
import ca.nrc.cadc.ac.xml.GroupWriter;
import ca.nrc.cadc.auth.AuthenticationUtil;
import ca.nrc.cadc.auth.IdentityManager;
import ca.nrc.cadc.profiler.Profiler;
import ca.nrc.cadc.rest.InlineContentHandler;
import java.io.IOException;
import java.security.Principal;
import java.util.ArrayList;
import java.util.List;
import javax.security.auth.Subject;
import org.apache.log4j.Logger;

public class ModifyAction extends AbstractAction {
    private static final Logger log = Logger.getLogger(ModifyAction.class);

    @Override
    protected InlineContentHandler getInlineContentHandler() {
        return new GroupContentHandler();
    }

    @Override
    protected void doGroupAction() throws IOException, GroupNotFoundException, UserNotFoundException, WriterException {
        Profiler profiler = new Profiler(ModifyAction.class);
        Group inputGroup = (Group) syncInput.getContent(GroupContentHandler.INLINE_CONTENT_TAG);
        if (requestInput.groupName == null) {
            throw new IllegalArgumentException("Group name not specified in modify request");
        }
        if (!requestInput.groupName.equals(inputGroup.getID().getName())) {
            throw new IllegalArgumentException("Group name in path (" + requestInput.groupName
                + ") does not match group in request body (" + inputGroup.getID().getName() + ")");
        }
        for (Group gr : inputGroup.getGroupMembers()) {
            if (gr.getID().getName().equals(inputGroup.getID().getName())) {
                throw new IllegalArgumentException("group cannot be a member of itself: " + gr.getID().getName());
            }
        }

        Group oldGroup = groupPersistence.getGroup(requestInput.groupName);
        profiler.checkpoint("get Group");

        profiler.checkpoint("modify Group");

        List<String> addedMembers = new ArrayList<>();
        IdentityManager im = AuthenticationUtil.getIdentityManager();
        for (User member : inputGroup.getUserMembers()) {
            if (!oldGroup.getUserMembers().remove(member)) {
                Subject toAddSubject = new Subject();
                for (Principal p : member.getIdentities()) {
                    toAddSubject.getPrincipals().add(p);
                }
                addedMembers.add(im.toDisplayString(toAddSubject));
            }
        }
        for (Group gr : inputGroup.getGroupMembers()) {
            if (!oldGroup.getGroupMembers().remove(gr)) {
                addedMembers.add(gr.getID().getName());
            }
        }
        if (addedMembers.isEmpty()) {
            addedMembers = null;
        }

        List<String> deletedMembers = new ArrayList<>();
        for (User member : oldGroup.getUserMembers()) {
            Subject toDeleteSubject = new Subject();
            for (Principal p : member.getIdentities()) {
                toDeleteSubject.getPrincipals().add(p);
            }
            deletedMembers.add(im.toDisplayString(toDeleteSubject));
        }
        for (Group gr : oldGroup.getGroupMembers()) {
            deletedMembers.add(gr.getID().getName());
        }
        if (deletedMembers.isEmpty()) {
            deletedMembers = null;
        }

        profiler.checkpoint("log GroupInfo");
        Group modifiedGroup = groupPersistence.modifyGroup(inputGroup);
        log.debug("Modified " + getLogGroupInfo(modifiedGroup.getID().getName(), deletedMembers, addedMembers));

        syncOutput.setHeader("Content-Type", "application/xml");
        syncOutput.setCode(200);
        GroupWriter groupWriter = new GroupWriter();
        groupWriter.write(modifiedGroup, syncOutput.getOutputStream());
    }
}
