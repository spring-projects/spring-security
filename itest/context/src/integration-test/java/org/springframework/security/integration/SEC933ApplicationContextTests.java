/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.integration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;

import static org.assertj.core.api.Assertions.assertThat;

@ContextConfiguration(locations = { "/sec-933-app-context.xml" })
@ExtendWith(SpringExtension.class)
public class SEC933ApplicationContextTests {

	@Autowired
	private UserDetailsService userDetailsService;

	@Test
	public void testSimpleApplicationContextBootstrap() {
		assertThat(this.userDetailsService).isNotNull();
	}

}
