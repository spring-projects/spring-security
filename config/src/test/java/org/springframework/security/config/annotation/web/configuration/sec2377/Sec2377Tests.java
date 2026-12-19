/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.configuration.sec2377;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.security.config.annotation.web.configuration.sec2377.a.Sec2377AConfig;
import org.springframework.security.config.annotation.web.configuration.sec2377.b.Sec2377BConfig;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.config.test.SpringTestContextExtension;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(SpringTestContextExtension.class)
public class Sec2377Tests {

	public final SpringTestContext parent = new SpringTestContext(this);

	public final SpringTestContext child = new SpringTestContext(this);

	@Test
	public void refreshContextWhenParentAndChildRegisteredThenNoException() {
		this.parent.register(Sec2377AConfig.class).autowire();
		ConfigurableApplicationContext context = this.child.register(Sec2377BConfig.class).getContext();
		context.setParent(this.parent.getContext());
		this.child.autowire();
	}

}
