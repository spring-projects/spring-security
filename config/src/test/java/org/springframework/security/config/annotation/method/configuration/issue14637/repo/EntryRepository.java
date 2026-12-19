/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration.issue14637.repo;

import org.springframework.data.repository.CrudRepository;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.issue14637.domain.Entry;

/**
 * @author Josh Cummings
 */
public interface EntryRepository extends CrudRepository<Entry, String> {

	@PreAuthorize("#entry.id == null")
	Entry save(Entry entry);

}
