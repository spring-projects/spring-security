/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package io.spring.gradle.convention;

import org.apache.commons.io.FileUtils;
import org.gradle.api.Project;
import org.gradle.api.plugins.JavaPlugin;
import org.gradle.testfixtures.ProjectBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 */
public class IntegrationPluginTest {
	Project rootProject;

	@AfterEach
	public void cleanup() throws Exception {
		if (rootProject != null) {
			FileUtils.deleteDirectory(rootProject.getProjectDir());
		}
	}

	@Test
	public void applyWhenNoSourceThenIntegrationTestTaskNull() {
		rootProject = ProjectBuilder.builder().build();
		rootProject.getPlugins().apply(JavaPlugin.class);
		rootProject.getPlugins().apply(IntegrationTestPlugin.class);

		assertThat(rootProject.getTasks().findByPath("integrationTest")).isNull();
	}

}
