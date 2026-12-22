/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.converter;

import java.net.URI;
import java.net.URL;
import java.util.Collections;
import java.util.Set;

import org.jspecify.annotations.Nullable;

import org.springframework.core.convert.TypeDescriptor;
import org.springframework.core.convert.converter.GenericConverter;

/**
 * A {@link GenericConverter} that converts an {@link Object} to a {@link URL}.
 *
 * @author Joe Grandja
 * @since 5.2
 */
final class ObjectToURLConverter implements GenericConverter {

	@Override
	public Set<ConvertiblePair> getConvertibleTypes() {
		return Collections.singleton(new ConvertiblePair(Object.class, URL.class));
	}

	@Override
	public @Nullable Object convert(@Nullable Object source, TypeDescriptor sourceType, TypeDescriptor targetType) {
		if (source == null) {
			return null;
		}
		if (source instanceof URL) {
			return source;
		}
		try {
			return new URI(source.toString()).toURL();
		}
		catch (Exception ex) {
			// Ignore
		}
		return null;
	}

}
