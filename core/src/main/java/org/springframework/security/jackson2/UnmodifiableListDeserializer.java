/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.jackson2;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * Custom deserializer for {@link UnmodifiableListMixin}.
 *
 * @author Rob Winch
 * @author Hyunmin Choi
 * @since 5.0.2
 * @see UnmodifiableListMixin
 * @deprecated as of 7.0
 */
@SuppressWarnings("removal")
@Deprecated(forRemoval = true)
class UnmodifiableListDeserializer extends AbstractUnmodifiableCollectionDeserializer<List> {

	@Override
	List createUnmodifiableCollection(Collection<Object> values) {
		return Collections.unmodifiableList(new ArrayList<>(values));
	}

}
