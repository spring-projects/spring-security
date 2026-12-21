/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.util.matcher;

import java.net.InetAddress;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link IpInetAddressMatcher}.
 *
 * @author Rob Winch
 */
class IpInetAddressMatcherTests {

	@Test
	void constructorWhenNullIpAddressThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new IpInetAddressMatcher(null))
			.withMessage("ipAddress cannot be empty");
	}

	@Test
	void constructorWhenEmptyIpAddressThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new IpInetAddressMatcher(""))
			.withMessage("ipAddress cannot be empty");
	}

	@Test
	void constructorWhenNegativeBitmaskThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new IpInetAddressMatcher("192.168.1.0/-8"))
			.withMessage("Bitmask of length -8 cannot be negative");
	}

	@Test
	void constructorWhenHostnameThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new IpInetAddressMatcher("example.com"))
			.withMessageContaining("doesn't look like an IP Address");
	}

	@Test
	void matchesWhenIpv4ExactMatchThenReturnsTrue() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.1");
		assertThat(matcher.matches(InetAddress.getByName("192.168.1.1"))).isTrue();
	}

	@Test
	void matchesWhenIpv4NoMatchThenReturnsFalse() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.1");
		assertThat(matcher.matches(InetAddress.getByName("192.168.1.2"))).isFalse();
	}

	@Test
	void matchesWhenIpv6ExactMatchThenReturnsTrue() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("fe80::21f:5bff:fe33:bd68");
		assertThat(matcher.matches(InetAddress.getByName("fe80::21f:5bff:fe33:bd68"))).isTrue();
	}

	@Test
	void matchesWhenIpv6NoMatchThenReturnsFalse() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("fe80::21f:5bff:fe33:bd68");
		assertThat(matcher.matches(InetAddress.getByName("fe80::21f:5bff:fe33:bd69"))).isFalse();
	}

	@Test
	void matchesWhenIpv4WithCidrMatchesSubnetThenReturnsTrue() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.0/24");
		assertThat(matcher.matches(InetAddress.getByName("192.168.1.1"))).isTrue();
		assertThat(matcher.matches(InetAddress.getByName("192.168.1.255"))).isTrue();
	}

	@Test
	void matchesWhenIpv4WithCidrOutsideSubnetThenReturnsFalse() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.0/24");
		assertThat(matcher.matches(InetAddress.getByName("192.168.2.1"))).isFalse();
		assertThat(matcher.matches(InetAddress.getByName("192.168.0.255"))).isFalse();
	}

	@Test
	void matchesWhenIpv6WithCidrMatchesSubnetThenReturnsTrue() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("2001:db8::/48");
		assertThat(matcher.matches(InetAddress.getByName("2001:db8:0:0:0:0:0:0"))).isTrue();
		assertThat(matcher.matches(InetAddress.getByName("2001:db8:0:ffff:ffff:ffff:ffff:ffff"))).isTrue();
	}

	@Test
	void matchesWhenIpv6WithCidrOutsideSubnetThenReturnsFalse() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("2001:db8::/48");
		assertThat(matcher.matches(InetAddress.getByName("2001:db8:1:0:0:0:0:0"))).isFalse();
	}

	@Test
	void matchesWhenIpv4AndIpv6AddressThenReturnsFalse() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.1");
		assertThat(matcher.matches(InetAddress.getByName("fe80::21f:5bff:fe33:bd68"))).isFalse();
	}

	@Test
	void matchesWhenIpv6AndIpv4AddressThenReturnsFalse() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("fe80::21f:5bff:fe33:bd68");
		assertThat(matcher.matches(InetAddress.getByName("192.168.1.1"))).isFalse();
	}

	@Test
	void matchesWhenIpv4AddressAndIpv6CidrThenReturnsFalse() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("2001:db8::/32");
		assertThat(matcher.matches(InetAddress.getByName("32.1.13.184"))).isFalse();
	}

	@Test
	void matchesWhenIpv6AddressAndIpv4CidrThenReturnsFalse() throws Exception {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("32.1.13.184/32");
		assertThat(matcher.matches(InetAddress.getByName("2001:db8::"))).isFalse();
	}

	@Test
	void matchesWhenStringIpv4MatchThenReturnsTrue() {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.1");
		assertThat(matcher.matches("192.168.1.1")).isTrue();
	}

	@Test
	void matchesWhenStringIpv4NoMatchThenReturnsFalse() {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.1");
		assertThat(matcher.matches("192.168.1.2")).isFalse();
	}

	@Test
	void matchesWhenStringNullThenReturnsFalse() {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.1");
		assertThat(matcher.matches((String) null)).isFalse();
	}

	@Test
	void matchesWhenInetAddressNullThenReturnsFalse() {
		IpInetAddressMatcher matcher = new IpInetAddressMatcher("192.168.1.1");
		assertThat(matcher.matches((InetAddress) null)).isFalse();
	}

}
