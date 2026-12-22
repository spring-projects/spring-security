/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.rsocket;

import io.micrometer.observation.ObservationRegistry;

import org.springframework.context.annotation.ImportSelector;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.util.ClassUtils;

/**
 * Used by {@link EnableWebFluxSecurity} to conditionally import observation configuration
 * when {@link ObservationRegistry} is present.
 *
 * @author Josh Cummings
 * @since 6.4
 */
class ReactiveObservationImportSelector implements ImportSelector {

	private static final boolean observabilityPresent;

	static {
		ClassLoader classLoader = ReactiveObservationImportSelector.class.getClassLoader();
		observabilityPresent = ClassUtils.isPresent("io.micrometer.observation.ObservationRegistry", classLoader);
	}

	@Override
	public String[] selectImports(AnnotationMetadata importingClassMetadata) {
		if (!observabilityPresent) {
			return new String[0];
		}
		return new String[] { ReactiveObservationConfiguration.class.getName() };
	}

}
