/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.taglibs.csrf;

import java.io.UnsupportedEncodingException;

import jakarta.servlet.jsp.JspException;
import jakarta.servlet.jsp.tagext.Tag;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockPageContext;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.DefaultCsrfToken;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Nick Williams
 */
public class AbstractCsrfTagTests {

	public MockTag tag;

	private MockHttpServletRequest request;

	private MockHttpServletResponse response;

	@BeforeEach
	public void setUp() {
		MockServletContext servletContext = new MockServletContext();
		this.request = new MockHttpServletRequest(servletContext);
		this.response = new MockHttpServletResponse();
		MockPageContext pageContext = new MockPageContext(servletContext, this.request, this.response);
		this.tag = new MockTag();
		this.tag.setPageContext(pageContext);
	}

	@Test
	public void noCsrfDoesNotRender() throws JspException, UnsupportedEncodingException {
		this.tag.handleReturn = "shouldNotBeRendered";
		int returned = this.tag.doEndTag();
		assertThat(returned).as("The returned value is not correct.").isEqualTo(Tag.EVAL_PAGE);
		assertThat(this.response.getContentAsString()).withFailMessage("The output value is not correct.")
			.isEqualTo("");
	}

	@Test
	public void hasCsrfRendersReturnedValue() throws JspException, UnsupportedEncodingException {
		CsrfToken token = new DefaultCsrfToken("X-Csrf-Token", "_csrf", "abc123def456ghi789");
		this.request.setAttribute(CsrfToken.class.getName(), token);
		this.tag.handleReturn = "fooBarBazQux";
		int returned = this.tag.doEndTag();
		assertThat(returned).as("The returned value is not correct.").isEqualTo(Tag.EVAL_PAGE);
		assertThat(this.response.getContentAsString()).withFailMessage("The output value is not correct.")
			.isEqualTo("fooBarBazQux");
		assertThat(this.tag.token).as("The token is not correct.").isSameAs(token);
	}

	@Test
	public void hasCsrfRendersDifferentValue() throws JspException, UnsupportedEncodingException {
		CsrfToken token = new DefaultCsrfToken("X-Csrf-Token", "_csrf", "abc123def456ghi789");
		this.request.setAttribute(CsrfToken.class.getName(), token);
		this.tag.handleReturn = "<input type=\"hidden\" />";
		int returned = this.tag.doEndTag();
		assertThat(returned).as("The returned value is not correct.").isEqualTo(Tag.EVAL_PAGE);
		assertThat(this.response.getContentAsString()).withFailMessage("The output value is not correct.")
			.isEqualTo("<input type=\"hidden\" />");
		assertThat(this.tag.token).as("The token is not correct.").isSameAs(token);
	}

	private static class MockTag extends AbstractCsrfTag {

		private CsrfToken token;

		private String handleReturn;

		@Override
		protected String handleToken(CsrfToken token) {
			this.token = token;
			return this.handleReturn;
		}

	}

}
