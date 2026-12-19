/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration.aot;

import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.CrudRepository;
import org.springframework.security.authorization.method.AuthorizeReturnObject;
import org.springframework.stereotype.Repository;

/**
 * A repository for accessing {@link Message}s.
 *
 * @author Rob Winch
 */
@Repository
@AuthorizeReturnObject
public interface MessageRepository extends CrudRepository<Message, Long> {

	@Query("select m from Message m where m.to.id = ?#{ authentication.name }")
	Iterable<Message> findAll();

	@Query("from org.springframework.security.config.annotation.method.configuration.aot.User u where u.id = ?#{ authentication.name }")
	UserProjection findCurrentUser();

}
