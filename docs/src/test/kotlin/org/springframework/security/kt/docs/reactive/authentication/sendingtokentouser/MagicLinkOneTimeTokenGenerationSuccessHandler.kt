/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.reactive.authentication.sendingtokentouser

import org.springframework.mail.MailSender
import org.springframework.mail.SimpleMailMessage
import org.springframework.security.authentication.ott.OneTimeToken
import org.springframework.security.web.server.authentication.ott.ServerOneTimeTokenGenerationSuccessHandler
import org.springframework.security.web.server.authentication.ott.ServerRedirectOneTimeTokenGenerationSuccessHandler
import org.springframework.stereotype.Component
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.server.ServerWebExchange
import org.springframework.web.util.UriComponentsBuilder
import reactor.core.publisher.Mono
import java.util.function.Function


// tag::snippet[]
@Component // <1>
class MagicLinkOneTimeTokenGenerationSuccessHandler(val mailSender: MailSender) : ServerOneTimeTokenGenerationSuccessHandler {

    private val redirectHandler: ServerOneTimeTokenGenerationSuccessHandler = ServerRedirectOneTimeTokenGenerationSuccessHandler("/ott/sent")

    override fun handle(exchange: ServerWebExchange, oneTimeToken: OneTimeToken): Mono<Void> {

        return Mono.just(exchange.request)
            .map(Function { request ->
                UriComponentsBuilder.fromUri(request.uri)
                    .replacePath(request.path.contextPath().value())
                    .replaceQuery(null)
                    .fragment(null)
                    .path("/login/ott")
                    .queryParam("token", oneTimeToken.getTokenValue())
                    .toUriString() // <2>
            })
            .flatMap(Function { uri ->
                val email = getUserEmail(oneTimeToken.getUsername()) // <3>
                val message = SimpleMailMessage()
                message.setTo(email)
                message.subject = "Your Spring Security One Time Token"
                message.text = "Use the following link to sign in into the application: $uri"
                this.mailSender.send(message) // <4>
                Mono.empty()
            })
            .then(this.redirectHandler.handle(exchange, oneTimeToken)) // <5>
    }

    private fun getUserEmail(username: String): String {
        /**/ return username
    }

}

@Controller
class PageController {

    @GetMapping("/ott/sent")
    fun ottSent(): String {
        return "my-template"
    }

}
// end::snippet[]