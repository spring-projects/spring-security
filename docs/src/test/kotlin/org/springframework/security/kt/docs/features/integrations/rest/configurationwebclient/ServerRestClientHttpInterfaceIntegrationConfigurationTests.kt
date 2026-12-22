/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.integrations.rest.configurationwebclient

import io.mockk.every
import io.mockk.mockkObject
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.assertj.core.api.Assertions
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider
import org.springframework.security.kt.docs.features.integrations.rest.clientregistrationid.UserService
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.ReactiveOAuth2AuthorizedClientManager
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.test.context.ContextConfiguration
import org.springframework.test.context.junit.jupiter.SpringExtension
import reactor.core.publisher.Mono
import java.time.Duration
import java.time.Instant

@ExtendWith(SpringExtension::class)
@ContextConfiguration(classes = [ServerWebClientHttpInterfaceIntegrationConfiguration::class])
internal class ServerRestClientHttpInterfaceIntegrationConfigurationTests {
    @Test
    @Throws(InterruptedException::class)
    fun getAuthenticatedUser(
        @Autowired webServer: MockWebServer,
        @Autowired authorizedClients: ReactiveOAuth2AuthorizedClientManager,
        @Autowired users: UserService
    ) {
        val registration = CommonOAuth2Provider.GITHUB.getBuilder("github").clientId("github").build()

        val issuedAt = Instant.now()
        val expiresAt = issuedAt.plus(Duration.ofMinutes(5))
        val token = OAuth2AccessToken(
            OAuth2AccessToken.TokenType.BEARER, "1234",
            issuedAt, expiresAt
        )
        val result = OAuth2AuthorizedClient(registration, "rob", token)
        mockkObject(authorizedClients)
        every {
            authorizedClients.authorize(any())
        } returns Mono.just(result)

        webServer.enqueue(
            MockResponse().addHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE).setBody(
                """
                {"login": "rob_winch", "id": 1234, "name": "Rob Winch" }
                
                """.trimIndent()
            )
        )

        users.getAuthenticatedUser()

        Assertions.assertThat(webServer.takeRequest().getHeader(HttpHeaders.AUTHORIZATION))
            .isEqualTo("Bearer " + token.getTokenValue())
    }
}
