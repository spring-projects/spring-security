/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config;

/**
 * @author luke
 */
public interface TestBusinessBean {

	void setInteger(int i);

	int getInteger();

	void setString(String s);

	void doSomething();

	void unprotected();

}
