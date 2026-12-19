/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap;

import javax.naming.Name;
import javax.naming.NamingEnumeration;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.ldap.core.DirContextAdapter;

import static org.assertj.core.api.Assertions.assertThat;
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
		SpringSecurityLdapTemplate.searchForSingleEntryInternal(this.ctx, mock(SearchControls.class), base, filter,
				params);
		assertThat(this.searchControls.getValue().getReturningObjFlag()).isTrue();
	}

}
