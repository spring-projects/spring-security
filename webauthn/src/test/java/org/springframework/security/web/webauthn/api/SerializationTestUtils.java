/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;

public final class SerializationTestUtils {

	private SerializationTestUtils() {
	}

	@SuppressWarnings("unchecked")
	public static <T extends Serializable> T serializeAndDeserialize(T object) {
		try {
			ByteArrayOutputStream baos = new ByteArrayOutputStream();
			try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
				oos.writeObject(object);
			}
			ByteArrayInputStream bais = new ByteArrayInputStream(baos.toByteArray());
			try (ObjectInputStream ois = new ObjectInputStream(bais)) {
				return (T) ois.readObject();
			}
		}
		catch (Exception ex) {
			throw new RuntimeException("Serialization round-trip failed", ex);
		}
	}

}
