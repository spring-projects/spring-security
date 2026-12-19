/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.jackson2;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;

/**
 * Abstract base class for deserializers that create unmodifiable collections from JSON
 * data. Subclasses like {@link UnmodifiableListDeserializer} and
 * {@link UnmodifiableSetDeserializer} should implement the method to define the specific
 * collection type and handle the deserialization logic.
 *
 * @param <T> the type of the unmodifiable collection, such as {@link List} or
 * {@link Set}.
 * @author Hyunmin Choi
 * @deprecated as of 7.0 in favor of
 * {@code org.springframework.security.jackson.AbstractUnmodifiableCollectionDeserializer}
 * based on Jackson 3
 */
@SuppressWarnings("removal")
@Deprecated(forRemoval = true)
abstract class AbstractUnmodifiableCollectionDeserializer<T> extends JsonDeserializer<T> {

	@Override
	public T deserialize(JsonParser jp, DeserializationContext ctxt) throws IOException {
		ObjectMapper mapper = (ObjectMapper) jp.getCodec();
		JsonNode node = mapper.readTree(jp);
		Collection<Object> values = new ArrayList<>();
		if (node instanceof ArrayNode arrayNode) {
			for (JsonNode elementNode : arrayNode) {
				values.add(mapper.readValue(elementNode.traverse(mapper), Object.class));
			}
		}
		else if (node != null) {
			values.add(mapper.readValue(node.traverse(mapper), Object.class));
		}
		return createUnmodifiableCollection(values);
	}

	/**
	 * Creates an unmodifiable collection from the given JSON node.
	 * @param values the values to add to the unmodifiable collection
	 * @return an unmodifiable collection with the deserialized elements.
	 * @throws IOException if an error occurs during deserialization.
	 */
	abstract T createUnmodifiableCollection(Collection<Object> values) throws IOException;

}
