/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method.aspectj;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.aopalliance.intercept.MethodInterceptor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockitoAnnotations;

import org.springframework.security.access.prepost.PreFilter;
import org.springframework.security.authorization.method.PreFilterAuthorizationMethodInterceptor;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Luke Taylor
 * @since 3.0.3
 */
public class PreFilterAspectTests {

	private MethodInterceptor interceptor;

	private PrePostSecured prePostSecured = new PrePostSecured();

	@BeforeEach
	public final void setUp() {
		MockitoAnnotations.initMocks(this);
		this.interceptor = new PreFilterAuthorizationMethodInterceptor();
		PreFilterAspect secAspect = PreFilterAspect.aspectOf();
		secAspect.setSecurityInterceptor(this.interceptor);
	}

	@Test
	public void preFilterMethodWhenListThenFilters() {
		List<String> objects = new ArrayList<>(Arrays.asList("apple", "banana", "aubergine", "orange"));
		assertThat(this.prePostSecured.preFilterMethod(objects)).containsExactly("apple", "aubergine");
	}

	@Test
	public void nestedDenyAllPreFilterDeniesAccess() {
		assertThat(this.prePostSecured.myObject().denyAllMethod(new ArrayList<>(List.of("deny")))).isEmpty();
	}

	static class PrePostSecured {

		@PreFilter("filterObject.startsWith('a')")
		List<String> preFilterMethod(List<String> objects) {
			return objects;
		}

		NestedObject myObject() {
			return new NestedObject();
		}

	}

	static class NestedObject {

		@PreFilter("filterObject == null")
		List<String> denyAllMethod(List<String> list) {
			return list;
		}

	}

}
