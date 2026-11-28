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

package org.springframework.security.ldap;

import javax.naming.Name;
import javax.naming.NamingEnumeration;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.dao.IncorrectResultSizeDataAccessException;
import org.springframework.ldap.core.DirContextAdapter;
import org.springframework.ldap.core.DirContextOperations;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

@ExtendWith(MockitoExtension.class)
public class SpringSecurityLdapTemplateTests {

	@Mock
	private DirContext ctx;

	@Captor
	private ArgumentCaptor<SearchControls> searchControls;

	@Mock
	private NamingEnumeration<SearchResult> resultsEnum;

	@Mock
	private SearchResult searchResult;

	// SEC-2405
	@Test
	public void searchForSingleEntryInternalAllowsReferrals() throws Exception {
		String base = "";
		String filter = "";
		String searchResultName = "ldap://example.com/dc=springframework,dc=org";
		Object[] params = new Object[] {};
		DirContextAdapter searchResultObject = mock(DirContextAdapter.class);
		given(this.ctx.getNameInNamespace()).willReturn("dc=springframework,dc=org");
		given(this.ctx.search(any(Name.class), eq(filter), eq(params), this.searchControls.capture()))
			.willReturn(this.resultsEnum);
		given(this.resultsEnum.hasMore()).willReturn(true, false);
		given(this.resultsEnum.next()).willReturn(this.searchResult);
		given(this.searchResult.getObject()).willReturn(searchResultObject);
		SearchControls controls = new SearchControls();
		controls.setReturningObjFlag(true);
		SpringSecurityLdapTemplate.searchForSingleEntryInternal(this.ctx, controls, base, filter, params);
		assertThat(this.searchControls.getValue().getReturningObjFlag()).isTrue();
	}

	// gh-20115
	@Test
	public void searchForSingleEntryInternalWhenDefaultSearchControlsThenDoesNotReturnObjects() throws Exception {
		Object[] params = new Object[] { "bob" };
		BasicAttributes attributes = new BasicAttributes(true);
		attributes.put("uid", "bob");
		SearchResult result = new SearchResult("uid=bob,ou=people", null, attributes);
		result.setNameInNamespace("uid=bob,ou=people,dc=springframework,dc=org");
		given(this.ctx.getNameInNamespace()).willReturn("dc=springframework,dc=org");
		given(this.ctx.search(any(Name.class), eq("(uid={0})"), eq(params), this.searchControls.capture()))
			.willReturn(this.resultsEnum);
		given(this.resultsEnum.hasMore()).willReturn(true, false);
		given(this.resultsEnum.next()).willReturn(result);
		DirContextOperations entry = SpringSecurityLdapTemplate.searchForSingleEntryInternal(this.ctx,
				new SearchControls(), "", "(uid={0})", params);
		assertThat(this.searchControls.getValue().getReturningObjFlag()).isFalse();
		assertThat(entry.getDn().toString()).isEqualTo("uid=bob,ou=people");
		assertThat(entry.getNameInNamespace()).isEqualTo("uid=bob,ou=people,dc=springframework,dc=org");
		assertThat(entry.getStringAttribute("uid")).isEqualTo("bob");
	}

	// gh-20115
	@Test
	public void searchForSingleEntryInternalWhenReturningObjFlagSetThenReturnsObjects() throws Exception {
		Object[] params = new Object[] { "bob" };
		DirContextAdapter searchResultObject = new DirContextAdapter("uid=bob,ou=people");
		given(this.ctx.getNameInNamespace()).willReturn("dc=springframework,dc=org");
		given(this.ctx.search(any(Name.class), eq("(uid={0})"), eq(params), this.searchControls.capture()))
			.willReturn(this.resultsEnum);
		given(this.resultsEnum.hasMore()).willReturn(true, false);
		given(this.resultsEnum.next()).willReturn(this.searchResult);
		given(this.searchResult.getObject()).willReturn(searchResultObject);
		SearchControls controls = new SearchControls();
		controls.setReturningObjFlag(true);
		DirContextOperations entry = SpringSecurityLdapTemplate.searchForSingleEntryInternal(this.ctx, controls, "",
				"(uid={0})", params);
		assertThat(this.searchControls.getValue().getReturningObjFlag()).isTrue();
		assertThat(entry).isSameAs(searchResultObject);
	}

	// gh-20115
	@Test
	public void searchForSingleEntryInternalDoesNotModifySuppliedSearchControls() throws Exception {
		Object[] params = new Object[] {};
		given(this.ctx.getNameInNamespace()).willReturn("dc=springframework,dc=org");
		given(this.ctx.search(any(Name.class), eq(""), eq(params), this.searchControls.capture()))
			.willReturn(this.resultsEnum);
		given(this.resultsEnum.hasMore()).willReturn(false);
		SearchControls controls = new SearchControls();
		assertThatExceptionOfType(IncorrectResultSizeDataAccessException.class).isThrownBy(
				() -> SpringSecurityLdapTemplate.searchForSingleEntryInternal(this.ctx, controls, "", "", params));
		assertThat(this.searchControls.getValue()).isNotSameAs(controls);
		assertThat(controls.getReturningObjFlag()).isFalse();
	}

}
