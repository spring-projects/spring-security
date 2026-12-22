/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.features.authentication.authenticationpasswordstoragedepgettingstarted;

import java.util.List;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import static org.springframework.security.core.userdetails.User.UserBuilder;

public class WithDefaultPasswordEncoderUsage {
	public UserDetails createSingleUser() {
		// tag::createSingleUser[]
		UserDetails user = User.withDefaultPasswordEncoder()
				.username("user")
				.password("password")
				.roles("user")
				.build();
		System.out.println(user.getPassword());
		// {argon2@SpringSecurity_v7_3}$argon2id$v=19$m=19456,t=2,p=1$/o2RXQWEBGirsYdTJXZ88g$W0x4/B56PZKqdfjG2+4M87y/c7h2Hw6A+/ACqy4EBSE
		// end::createSingleUser[]
		return user;
	}

	public List<UserDetails> createMultipleUsers() {
		// tag::createMultipleUsers[]
		UserBuilder users = User.withDefaultPasswordEncoder();
		UserDetails user = users
				.username("user")
				.password("password")
				.roles("USER")
				.build();
		UserDetails admin = users
				.username("admin")
				.password("password")
				.roles("USER","ADMIN")
				.build();
		// end::createMultipleUsers[]
		return List.of(user, admin);
	}
}
