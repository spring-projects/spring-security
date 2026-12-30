/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.addingcustomfilter

import org.assertj.core.api.Assertions.assertThatExceptionOfType
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.core.userdetails.User
import org.springframework.security.core.userdetails.UserDetails
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.provisioning.InMemoryUserDetailsManager
import org.springframework.test.context.ContextConfiguration
import org.springframework.test.context.junit.jupiter.SpringExtension
import org.springframework.test.context.web.WebAppConfiguration
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated
import org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

@ExtendWith(SpringExtension::class)
@ContextConfiguration(
	classes = [
		CustomFilterBeforeTests.UserDetailsConfig::class,
		CustomFilterBeforeTests.ApiController::class,
		SecurityConfigBefore::class
	]
)
@WebAppConfiguration
class CustomFilterBeforeTests {

	@Autowired
	private lateinit var context: WebApplicationContext

	private lateinit var mvc: MockMvc

	@BeforeEach
	fun setup() {
		this.mvc = MockMvcBuilders.webAppContextSetup(this.context)
			.apply<DefaultMockMvcBuilder>(springSecurity())
			.build();
	}

	@Test
	fun tenantFilterWhenHeaderMissingThenAccessDenied() {
		assertThatExceptionOfType(Exception::class.java)
			.isThrownBy { this.mvc.perform(get("/api").with(user("user"))).andReturn() }
	}

	@Test
	fun tenantFilterWhenHeaderPresentThenContinuesFilterChain() {
		this.mvc.perform(get("/api")
				.with(user("user"))
				.header("X-Tenant-Id", "some-tenant-id"))
			.andExpect(status().isOk)
			.andExpect(authenticated().withUsername("user"))
	}

	@Configuration
	open class UserDetailsConfig {
		@Bean
		open fun userDetailsService(): UserDetailsService {
			@Suppress("DEPRECATION")
			val user: UserDetails = User.withDefaultPasswordEncoder()
				.username("user")
				.password("password")
				.roles("USER")
				.build()
			return InMemoryUserDetailsManager(user)
		}
	}

	@RestController
	class ApiController {

		@GetMapping("/api")
		fun api(): String {
			return "ok"
		}

	}
}
