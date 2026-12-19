/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core;

import java.io.DataInputStream;
import java.io.InputStream;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class JavaVersionTests {

	private static final int JDK17_CLASS_VERSION = 61;

	@Test
	public void authenticationWhenJdk17ThenCorrectJdkCompatibility() throws Exception {
		assertClassVersion(Authentication.class, JDK17_CLASS_VERSION);
	}

	private void assertClassVersion(Class<?> clazz, int classVersion) throws Exception {
		String classResourceName = clazz.getName().replaceAll("\\.", "/") + ".class";
		try (InputStream input = Thread.currentThread()
			.getContextClassLoader()
			.getResourceAsStream(classResourceName)) {
			DataInputStream data = new DataInputStream(input);
			data.readInt();
			data.readShort(); // minor
			int major = data.readShort();
			assertThat(major).isEqualTo(classVersion);
		}
	}

}
