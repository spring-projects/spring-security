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

import org.springframework.security.access.prepost.PostFilter;
import org.springframework.security.authorization.method.PostFilterAuthorizationMethodInterceptor;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Luke Taylor
 * @since 3.0.3
 */
public class PostFilterAspectTests {

	private MethodInterceptor interceptor;

	private PrePostSecured prePostSecured = new PrePostSecured();

	@BeforeEach
	public final void setUp() {
		MockitoAnnotations.initMocks(this);
		this.interceptor = new PostFilterAuthorizationMethodInterceptor();
		PostFilterAspect secAspect = PostFilterAspect.aspectOf();
		secAspect.setSecurityInterceptor(this.interceptor);
	}

	@Test
	public void preFilterMethodWhenListThenFilters() {
		List<String> objects = new ArrayList<>(Arrays.asList("apple", "banana", "aubergine", "orange"));
		assertThat(this.prePostSecured.postFilterMethod(objects)).containsExactly("apple", "aubergine");
	}

	@Test
	public void nestedDenyAllPostFilterDeniesAccess() {
		assertThat(this.prePostSecured.myObject().denyAllMethod()).isEmpty();
	}

	static class PrePostSecured {

		@PostFilter("filterObject.startsWith('a')")
		List<String> postFilterMethod(List<String> objects) {
			return objects;
		}

		NestedObject myObject() {
			return new NestedObject();
		}

	}

	static class NestedObject {

		@PostFilter("filterObject == null")
		List<String> denyAllMethod() {
			return new ArrayList<>(List.of("deny"));
		}

	}

}
