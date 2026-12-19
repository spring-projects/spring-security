/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ui;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Daniel Garnier-Moiroux
 * @since 6.4
 */
class HtmlTemplatesTests {

	@Test
	void processTemplateWhenNoVariablesThenRendersTemplate() {
		String template = """
				<ul>
					<li>Lorem ipsum dolor sit amet</li>
					<li>consectetur adipiscing elit</li>
					<li>sed do eiusmod tempor incididunt ut labore</li>
					<li>et dolore magna aliqua</li>
				</ul>
				""";

		assertThat(HtmlTemplates.fromTemplate(template).render()).isEqualTo(template);
	}

	@Test
	void renderWhenVariablesThenRendersTemplate() {
		String template = """
				<ul>
					<li>{{one}}</li>
					<li>{{two}}</li>
				</ul>
				""";

		String renderedTemplate = HtmlTemplates.fromTemplate(template)
			.withValue("one", "Lorem ipsum dolor sit amet")
			.withValue("two", "consectetur adipiscing elit")
			.render();

		assertThat(renderedTemplate).isEqualTo("""
				<ul>
					<li>Lorem ipsum dolor sit amet</li>
					<li>consectetur adipiscing elit</li>
				</ul>
				""");
	}

	@Test
	void renderWhenVariablesThenEscapedAndRender() {
		String template = "<p>{{content}}</p>";

		String renderedTemplate = HtmlTemplates.fromTemplate(template)
			.withValue("content", "The <a> tag is very common in HTML.")
			.render();

		assertThat(renderedTemplate).isEqualTo("<p>The &lt;a&gt; tag is very common in HTML.</p>");
	}

	@Test
	void renderWhenRawHtmlVariablesThenRendersTemplate() {
		String template = """
				<p>
					The {{title}} is a placeholder text used in print.
				</p>
				""";

		String renderedTemplate = HtmlTemplates.fromTemplate(template)
			.withRawHtml("title", "<strong>Lorem Ipsum</strong>")
			.render();

		assertThat(renderedTemplate).isEqualTo("""
				<p>
					The <strong>Lorem Ipsum</strong> is a placeholder text used in print.
				</p>
				""");
	}

	@Test
	void renderWhenRawHtmlVariablesThenTrimsTrailingNewline() {
		String template = """
				<ul>
				{{content}}
				</ul>
				""";

		String renderedTemplate = HtmlTemplates.fromTemplate(template)
			.withRawHtml("content", "<li>Lorem ipsum dolor sit amet</li>".indent(2))
			.render();

		assertThat(renderedTemplate).isEqualTo("""
				<ul>
				  <li>Lorem ipsum dolor sit amet</li>
				</ul>
				""");
	}

	@Test
	void renderWhenEmptyVariablesThenRender() {
		String template = """
				<li>One: {{one}}</li>
				{{two}}
				""";

		String renderedTemplate = HtmlTemplates.fromTemplate(template)
			.withValue("one", "")
			.withRawHtml("two", "")
			.render();

		assertThat(renderedTemplate).isEqualTo("""
				<li>One: </li>

				""");
	}

	@Test
	void renderWhenMissingVariablesThenThrows() {
		String template = """
				<li>One: {{one}}</li>
				<li>Two: {{two}}</li>
				{{three}}
				""";

		HtmlTemplates.Builder templateBuilder = HtmlTemplates.fromTemplate(template)
			.withValue("one", "Lorem ipsum dolor sit amet");
		assertThatExceptionOfType(IllegalStateException.class).isThrownBy(templateBuilder::render)
			.withMessage("Unused placeholders in template: [two, three]");
	}

}
