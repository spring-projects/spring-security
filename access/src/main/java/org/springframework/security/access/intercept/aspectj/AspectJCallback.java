/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.intercept.aspectj;

/**
 * Called by the {@link AspectJMethodSecurityInterceptor} when it wishes for the AspectJ
 * processing to continue. Typically implemented in the <code>around()</code> advice as a
 * simple <code>return proceed();</code> statement.
 *
 * @author Ben Alex
 * @deprecated This class will be removed from the public API. Please either use
 * `spring-security-aspects`, Spring Security's method security support or create your own
 * class that uses Spring AOP annotations.
 */
@Deprecated
public interface AspectJCallback {

	Object proceedWithObject();

}
