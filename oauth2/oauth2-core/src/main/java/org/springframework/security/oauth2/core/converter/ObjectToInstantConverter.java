/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.converter;

import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.Set;

import org.jspecify.annotations.Nullable;

import org.springframework.core.convert.TypeDescriptor;
import org.springframework.core.convert.converter.GenericConverter;

/**
 * A {@link GenericConverter} that converts an {@link Object} to an {@link Instant}.
 *
 * @author Joe Grandja
 * @since 5.2
 */
final class ObjectToInstantConverter implements GenericConverter {

	@Override
	public Set<ConvertiblePair> getConvertibleTypes() {
		return Collections.singleton(new ConvertiblePair(Object.class, Instant.class));
	}

	@Override
	public @Nullable Object convert(@Nullable Object source, TypeDescriptor sourceType, TypeDescriptor targetType) {
		if (source == null) {
			return null;
		}
		if (source instanceof Instant) {
			return source;
		}
		if (source instanceof Date) {
			return ((Date) source).toInstant();
		}
		if (source instanceof Number) {
			return Instant.ofEpochSecond(((Number) source).longValue());
		}
		try {
			return Instant.ofEpochSecond(Long.parseLong(source.toString()));
		}
		catch (Exception ex) {
			// Ignore
		}
		try {
			return Instant.parse(source.toString());
		}
		catch (Exception ex) {
			// Ignore
		}
		return null;
	}

}
