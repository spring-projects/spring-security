/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.jackson;

import tools.jackson.core.Version;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import tools.jackson.databind.jsontype.PolymorphicTypeValidator;
import tools.jackson.databind.module.SimpleModule;

/**
 * Jackson module allowing to contribute {@link PolymorphicTypeValidator} configuration.
 *
 * @author Sebastien Deleuze
 * @since 7.0
 */
public abstract class SecurityJacksonModule extends SimpleModule {

	public SecurityJacksonModule() {
		super();
	}

	public SecurityJacksonModule(String name, Version version) {
		super(name, version, null);
	}

	public abstract void configurePolymorphicTypeValidator(BasicPolymorphicTypeValidator.Builder builder);

}
