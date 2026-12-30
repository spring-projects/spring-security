/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * Authentication success and failure events which can be published to the Spring
 * application context.
 *
 * The <code>ProviderManager</code> automatically publishes events to the application
 * context. These events are received by all registered Spring
 * <code>ApplicationListener</code>s.
 */
@NullMarked
package org.springframework.security.authentication.event;

import org.jspecify.annotations.NullMarked;
