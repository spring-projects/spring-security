/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.method.sec2136;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;

/**
 * @author Rob Winch
 * @since 3.2
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration("sec2136.xml")
public class Sec2136Tests {

	@Test
	public void configurationLoads() {
	}

}
