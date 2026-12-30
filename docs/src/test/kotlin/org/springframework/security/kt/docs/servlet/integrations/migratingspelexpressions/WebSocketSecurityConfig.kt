/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.integrations.migratingspelexpressions

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.messaging.Message
import org.springframework.security.authorization.AuthorizationManager
import org.springframework.security.messaging.access.expression.MessageExpressionAuthorizationManager
import org.springframework.security.messaging.access.intercept.MessageMatcherDelegatingAuthorizationManager

// tag::snippet[]
@Configuration
open class WebSocketSecurityConfig {

    @Bean
    open fun messageAuthorizationManager(messages: MessageMatcherDelegatingAuthorizationManager.Builder): AuthorizationManager<Message<*>> {
        messages
            // ...
            .simpSubscribeDestMatchers("/topic/friends/{friend}")
            .access(MessageExpressionAuthorizationManager("#friend == 'john'"))
        // ...

        return messages.build()
    }

}
// end::snippet[]