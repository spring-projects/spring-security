/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.socket;

import io.micrometer.observation.ObservationRegistry;

import org.springframework.context.annotation.ImportSelector;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.util.ClassUtils;

/**
 * Used by {@link EnableWebSocketSecurity} to conditionally import observation
 * configuration when {@link ObservationRegistry} is present.
 *
 * @author Josh Cummings
 * @since 6.4
 */
class WebSocketObservationImportSelector implements ImportSelector {

	private static final boolean observabilityPresent;

	static {
		ClassLoader classLoader = WebSocketObservationImportSelector.class.getClassLoader();
		observabilityPresent = ClassUtils.isPresent("io.micrometer.observation.ObservationRegistry", classLoader);
	}

	@Override
	public String[] selectImports(AnnotationMetadata importingClassMetadata) {
		if (!observabilityPresent) {
			return new String[0];
		}
		return new String[] { WebSocketObservationConfiguration.class.getName() };
	}

}
