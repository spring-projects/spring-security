/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package sample;

import org.junit.Test;
import org.springframework.core.Ordered;

public class TheTest {
	@Test
	public void compilesAndRuns() {
		Ordered ordered = new Ordered() {
			@Override
			public int getOrder() {
				return 0;
			}
		};
	}
}