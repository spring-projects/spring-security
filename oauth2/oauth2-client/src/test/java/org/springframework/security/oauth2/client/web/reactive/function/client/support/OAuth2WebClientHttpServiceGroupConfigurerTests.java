/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.web.reactive.function.client.support;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.client.ClientRegistrationIdProcessor;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.service.invoker.HttpServiceProxyFactory;
import org.springframework.web.service.registry.HttpServiceGroupConfigurer;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;

/**
 * Tests {@link OAuth2WebClientHttpServiceGroupConfigurer}.
 *
 * @author Rob Winch
 */
@ExtendWith(MockitoExtension.class)
class OAuth2WebClientHttpServiceGroupConfigurerTests {

	@Mock
	private OAuth2AuthorizedClientManager authoriedClientManager;

	@Mock
	private HttpServiceGroupConfigurer.Groups<WebClient.Builder> groups;

	@Captor
	ArgumentCaptor<HttpServiceGroupConfigurer.ProxyFactoryCallback> forProxyFactory;

	@Mock
	private HttpServiceProxyFactory.Builder factoryBuilder;

	@Captor
	private ArgumentCaptor<HttpServiceGroupConfigurer.ClientCallback<WebClient.Builder>> configureClient;

	@Mock
	private WebClient.Builder clientBuilder;

	@Test
	void configureGroupsConfigureProxyFactory() {

		OAuth2WebClientHttpServiceGroupConfigurer configurer = OAuth2WebClientHttpServiceGroupConfigurer
			.from(this.authoriedClientManager);

		configurer.configureGroups(this.groups);
		verify(this.groups).forEachProxyFactory(this.forProxyFactory.capture());

		this.forProxyFactory.getValue().withProxyFactory(null, this.factoryBuilder);

		verify(this.factoryBuilder).httpRequestValuesProcessor(ClientRegistrationIdProcessor.DEFAULT_INSTANCE);
	}

	@Test
	void configureGroupsConfigureClient() {
		OAuth2WebClientHttpServiceGroupConfigurer configurer = OAuth2WebClientHttpServiceGroupConfigurer
			.from(this.authoriedClientManager);

		configurer.configureGroups(this.groups);
		verify(this.groups).forEachClient(this.configureClient.capture());

		this.configureClient.getValue().withClient(null, this.clientBuilder);

		verify(this.clientBuilder).filter(any(ExchangeFilterFunction.class));
	}

}
