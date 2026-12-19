/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.acls.model;

/**
 * Strategy interface that provides the ability to determine which {@link ObjectIdentity}
 * will be returned for a particular domain object.
 *
 * @author Ben Alex
 */
public interface ObjectIdentityRetrievalStrategy {

	ObjectIdentity getObjectIdentity(Object domainObject);

}
