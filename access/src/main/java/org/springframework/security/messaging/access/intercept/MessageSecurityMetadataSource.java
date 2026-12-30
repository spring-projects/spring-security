/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.messaging.access.intercept;

import org.springframework.messaging.Message;
import org.springframework.security.access.SecurityMetadataSource;

/**
 * A {@link SecurityMetadataSource} that is used for securing {@link Message}.
 *
 * @author Rob Winch
 * @since 4.0
 * @see ChannelSecurityInterceptor
 * @see DefaultMessageSecurityMetadataSource
 * @deprecated Use {@link MessageMatcherDelegatingAuthorizationManager} instead
 */
@Deprecated
public interface MessageSecurityMetadataSource extends SecurityMetadataSource {

}
