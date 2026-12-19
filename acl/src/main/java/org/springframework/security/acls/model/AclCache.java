/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.acls.model;

import java.io.Serializable;

import org.jspecify.annotations.Nullable;

import org.springframework.security.acls.jdbc.JdbcAclService;

/**
 * A caching layer for {@link JdbcAclService}.
 *
 * @author Ben Alex
 */
public interface AclCache {

	void evictFromCache(Serializable pk);

	void evictFromCache(ObjectIdentity objectIdentity);

	@Nullable MutableAcl getFromCache(ObjectIdentity objectIdentity);

	@Nullable MutableAcl getFromCache(Serializable pk);

	void putInCache(MutableAcl acl);

	void clearCache();

}
