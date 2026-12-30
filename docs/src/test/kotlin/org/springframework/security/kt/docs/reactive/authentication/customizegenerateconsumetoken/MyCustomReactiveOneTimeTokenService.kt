/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.reactive.authentication.customizegenerateconsumetoken

import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest
import org.springframework.security.authentication.ott.OneTimeToken
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken
import org.springframework.security.authentication.ott.reactive.ReactiveOneTimeTokenService
import reactor.core.publisher.Mono

class MyCustomReactiveOneTimeTokenService: ReactiveOneTimeTokenService {

    override fun generate(request: GenerateOneTimeTokenRequest): Mono<OneTimeToken> {
        TODO("Not yet implemented")
    }

    override fun consume(authenticationToken: OneTimeTokenAuthenticationToken): Mono<OneTimeToken> {
        TODO("Not yet implemented")
    }


}