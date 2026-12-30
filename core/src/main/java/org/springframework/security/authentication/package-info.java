/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * Core classes and interfaces related to user authentication, which are used throughout
 * Spring Security.
 * <p>
 * Of key importance is the
 * {@link org.springframework.security.authentication.AuthenticationManager
 * AuthenticationManager} and its default implementation
 * {@link org.springframework.security.authentication.ProviderManager ProviderManager},
 * which maintains a list
 * {@link org.springframework.security.authentication.AuthenticationProvider
 * AuthenticationProvider}s to which it delegates authentication requests.
 */
@NullMarked
package org.springframework.security.authentication;

import org.jspecify.annotations.NullMarked;
