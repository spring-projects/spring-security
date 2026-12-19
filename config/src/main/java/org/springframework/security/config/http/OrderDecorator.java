/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.http;

import org.springframework.beans.BeanMetadataElement;
import org.springframework.core.Ordered;

/**
 * Wrapper to provide ordering to a {@link BeanMetadataElement}.
 *
 * @author Rob Winch
 */
class OrderDecorator implements Ordered {

	final BeanMetadataElement bean;

	final int order;

	OrderDecorator(BeanMetadataElement bean, SecurityFilters filterOrder) {
		this.bean = bean;
		this.order = filterOrder.getOrder();
	}

	OrderDecorator(BeanMetadataElement bean, int order) {
		this.bean = bean;
		this.order = order;
	}

	@Override
	public int getOrder() {
		return this.order;
	}

	@Override
	public String toString() {
		return this.bean + ", order = " + this.order;
	}

}
