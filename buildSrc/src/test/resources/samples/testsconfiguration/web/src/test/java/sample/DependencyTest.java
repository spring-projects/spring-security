/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package sample;

import org.junit.*;

public class DependencyTest {
	@Test
	public void findsDependencyOnClasspath() {
		new Dependency();
	}
}