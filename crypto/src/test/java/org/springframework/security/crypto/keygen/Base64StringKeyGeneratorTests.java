/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.keygen;

import java.util.Base64;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Rob Winch
 * @author Andrey Litvitski
 * @since 5.0
 */
public class Base64StringKeyGeneratorTests {

	@Test
	public void constructorIntWhenEqual0ThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new Base64StringKeyGenerator(0));
	}

	@Test
	public void constructorEncoderWhenEncoderNullThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new Base64StringKeyGenerator(null));
	}

	@Test
	public void generateKeyWhenDefaultConstructorThen32Bytes() {
		String result = new Base64StringKeyGenerator().generateKey();
		assertThat(Base64.getDecoder().decode(result.getBytes())).hasSize(32);
	}

	@Test
	public void generateKeyWhenCustomKeySizeThen32Bytes() {
		int size = 40;
		String result = new Base64StringKeyGenerator(size).generateKey();
		assertThat(Base64.getDecoder().decode(result.getBytes())).hasSize(size);
	}

	@Test
	public void generateKeyWhenBase64Then32Bytes() {
		String result = new Base64StringKeyGenerator(Base64.getUrlEncoder()).generateKey();
		assertThat(Base64.getUrlDecoder().decode(result.getBytes())).hasSize(32);
	}

	@Test
	public void generateKeyWhenBase64AndCustomKeySizeThen32Bytes() {
		int size = 40;
		String result = new Base64StringKeyGenerator(Base64.getUrlEncoder(), size).generateKey();
		assertThat(Base64.getUrlDecoder().decode(result.getBytes())).hasSize(size);
	}

}
