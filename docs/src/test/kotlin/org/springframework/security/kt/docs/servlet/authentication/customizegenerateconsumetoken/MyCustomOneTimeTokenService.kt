/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.authentication.customizegenerateconsumetoken

import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest
import org.springframework.security.authentication.ott.OneTimeToken
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken
import org.springframework.security.authentication.ott.OneTimeTokenService

class MyCustomOneTimeTokenService: OneTimeTokenService {

    override fun generate(request: GenerateOneTimeTokenRequest): OneTimeToken {
        TODO("Not yet implemented")
    }

    override fun consume(authenticationToken: OneTimeTokenAuthenticationToken): OneTimeToken? {
        TODO("Not yet implemented")
    }

}