/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.jaas.memory;

import java.lang.reflect.Method;
import java.util.Collections;
import java.util.Map;

import javax.security.auth.login.AppConfigurationEntry;
import javax.security.auth.login.AppConfigurationEntry.LoginModuleControlFlag;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.jaas.TestLoginModule;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link InMemoryConfiguration}.
 *
 * @author Rob Winch
 */
public class InMemoryConfigurationTests {

	private AppConfigurationEntry[] defaultEntries;

	private Map<String, AppConfigurationEntry[]> mappedEntries;

	@BeforeEach
	public void setUp() {
		this.defaultEntries = new AppConfigurationEntry[] { new AppConfigurationEntry(TestLoginModule.class.getName(),
				LoginModuleControlFlag.REQUIRED, Collections.<String, Object>emptyMap()) };
		this.mappedEntries = Collections.<String, AppConfigurationEntry[]>singletonMap("name",
				new AppConfigurationEntry[] { new AppConfigurationEntry(TestLoginModule.class.getName(),
						LoginModuleControlFlag.OPTIONAL, Collections.<String, Object>emptyMap()) });
	}

	@Test
	public void constructorNullDefault() {
		assertThat(new InMemoryConfiguration((AppConfigurationEntry[]) null).getAppConfigurationEntry("name")).isNull();
	}

	@Test
	public void constructorNullMapped() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new InMemoryConfiguration((Map<String, AppConfigurationEntry[]>) null));
	}

	@Test
	public void constructorEmptyMap() {
		assertThat(new InMemoryConfiguration(Collections.<String, AppConfigurationEntry[]>emptyMap())
			.getAppConfigurationEntry("name")).isNull();
	}

	@Test
	public void constructorEmptyMapNullDefault() {
		assertThat(new InMemoryConfiguration(Collections.<String, AppConfigurationEntry[]>emptyMap(), null)
			.getAppConfigurationEntry("name")).isNull();
	}

	@Test
	public void constructorNullMapNullDefault() {
		assertThatIllegalArgumentException().isThrownBy(() -> new InMemoryConfiguration(null, null));
	}

	@Test
	public void nonnullDefault() {
		InMemoryConfiguration configuration = new InMemoryConfiguration(this.defaultEntries);
		assertThat(configuration.getAppConfigurationEntry("name")).isEqualTo(this.defaultEntries);
	}

	@Test
	public void mappedNonnullDefault() {
		InMemoryConfiguration configuration = new InMemoryConfiguration(this.mappedEntries, this.defaultEntries);
		assertThat(this.defaultEntries).isEqualTo(configuration.getAppConfigurationEntry("missing"));
		assertThat(this.mappedEntries).containsEntry("name", configuration.getAppConfigurationEntry("name"));
	}

	@Test
	public void jdk5Compatable() throws Exception {
		Method method = InMemoryConfiguration.class.getDeclaredMethod("refresh");
		assertThat(method.getDeclaringClass()).isEqualTo(InMemoryConfiguration.class);
	}

}
