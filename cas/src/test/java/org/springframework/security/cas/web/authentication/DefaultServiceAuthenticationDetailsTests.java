/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.cas.web.authentication;

import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.support.GenericXmlApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.cas.ServiceProperties;
import org.springframework.security.cas.authentication.ServiceAuthenticationDetails;
import org.springframework.security.web.util.UrlUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 */
public class DefaultServiceAuthenticationDetailsTests {

	private DefaultServiceAuthenticationDetails details;

	private MockHttpServletRequest request;

	private Pattern artifactPattern;

	private String casServiceUrl;

	private ConfigurableApplicationContext context;

	@BeforeEach
	public void setUp() {
		this.casServiceUrl = "https://localhost:8443/j_spring_security_cas";
		this.request = new MockHttpServletRequest();
		this.request.setScheme("https");
		this.request.setServerName("localhost");
		this.request.setServerPort(8443);
		this.request.setRequestURI("/cas-sample/secure/");
		this.artifactPattern = DefaultServiceAuthenticationDetails
			.createArtifactPattern(ServiceProperties.DEFAULT_CAS_ARTIFACT_PARAMETER);
	}

	@AfterEach
	public void cleanup() {
		if (this.context != null) {
			this.context.close();
		}
	}

	@Test
	public void getServiceUrlNullQuery() throws Exception {
		this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, this.request, this.artifactPattern);
		assertThat(this.details.getServiceUrl()).isEqualTo(UrlUtils.buildFullRequestUrl(this.request));
	}

	@Test
	public void getServiceUrlTicketOnlyParam() throws Exception {
		this.request.setQueryString("ticket=123");
		this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, this.request, this.artifactPattern);
		String serviceUrl = this.details.getServiceUrl();
		this.request.setQueryString(null);
		assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(this.request));
	}

	@Test
	public void getServiceUrlTicketFirstMultiParam() throws Exception {
		this.request.setQueryString("ticket=123&other=value");
		this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, this.request, this.artifactPattern);
		String serviceUrl = this.details.getServiceUrl();
		this.request.setQueryString("other=value");
		assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(this.request));
	}

	@Test
	public void getServiceUrlTicketLastMultiParam() throws Exception {
		this.request.setQueryString("other=value&ticket=123");
		this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, this.request, this.artifactPattern);
		String serviceUrl = this.details.getServiceUrl();
		this.request.setQueryString("other=value");
		assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(this.request));
	}

	@Test
	public void getServiceUrlTicketMiddleMultiParam() throws Exception {
		this.request.setQueryString("other=value&ticket=123&last=this");
		this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, this.request, this.artifactPattern);
		String serviceUrl = this.details.getServiceUrl();
		this.request.setQueryString("other=value&last=this");
		assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(this.request));
	}

	@Test
	public void getServiceUrlRepeatedTicketParams() throws Exception {
		assertServiceUrlQuery("ticket=123&ticket=456", null);
	}

	@Test
	public void getServiceUrlRepeatedTicketParamsAmongOthers() throws Exception {
		assertServiceUrlQuery("ticket=123&other=value&ticket=456&last=this&ticket=789", "other=value&last=this");
	}

	@Test
	public void getServiceUrlParamNameEndingWithTicketIsUnchanged() throws Exception {
		assertServiceUrlQuery("myticket=123", "myticket=123");
		assertServiceUrlQuery("other=value&myticket=123&ticket=456", "other=value&myticket=123");
	}

	@Test
	public void getServiceUrlParamNameStartingWithTicketIsUnchanged() throws Exception {
		assertServiceUrlQuery("ticketing=123&ticket=456", "ticketing=123");
	}

	@Test
	public void getServiceUrlParamValueContainingTicketIsUnchanged() throws Exception {
		assertServiceUrlQuery("other=ticket=123&ticket=456", "other=ticket=123");
		assertServiceUrlQuery("other=a&ticket=1", "other=a");
		assertServiceUrlQuery("other=a&b=ticket=1", "other=a&b=ticket=1");
	}

	@Test
	public void getServiceUrlTicketParamWithoutValue() throws Exception {
		assertServiceUrlQuery("other=value&ticket", "other=value");
		assertServiceUrlQuery("ticket=&other=value", "other=value");
	}

	@Test
	public void getServiceUrlPreservesOrderAndEncodingOfOtherParams() throws Exception {
		assertServiceUrlQuery("b=2&a=%20x&ticket=123&b=3&c=a%26b", "b=2&a=%20x&b=3&c=a%26b");
	}

	private void assertServiceUrlQuery(String queryString, String expectedQuery) throws Exception {
		this.request.setQueryString(queryString);
		this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, this.request, this.artifactPattern);
		String serviceUrl = this.details.getServiceUrl();
		this.request.setQueryString(expectedQuery);
		assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(this.request));
	}

	@Test
	public void getServiceUrlDoesNotUseHostHeader() throws Exception {
		this.casServiceUrl = "https://example.com/j_spring_security_cas";
		this.request.setServerName("evil.com");
		this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, this.request, this.artifactPattern);
		assertThat(this.details.getServiceUrl()).isEqualTo("https://example.com/cas-sample/secure/");
	}

	@Test
	public void getServiceUrlDoesNotUseHostHeaderExplicit() {
		this.casServiceUrl = "https://example.com/j_spring_security_cas";
		this.request.setServerName("evil.com");
		ServiceAuthenticationDetails details = loadServiceAuthenticationDetails(
				"defaultserviceauthenticationdetails-explicit.xml");
		assertThat(details.getServiceUrl()).isEqualTo("https://example.com/cas-sample/secure/");
	}

	private ServiceAuthenticationDetails loadServiceAuthenticationDetails(String resourceName) {
		this.context = new GenericXmlApplicationContext(getClass(), resourceName);
		ServiceAuthenticationDetailsSource source = this.context.getBean(ServiceAuthenticationDetailsSource.class);
		return source.buildDetails(this.request);
	}

}
