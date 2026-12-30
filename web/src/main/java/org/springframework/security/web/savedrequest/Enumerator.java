/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.savedrequest;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

/**
 * <p>
 * Adapter that wraps an <code>Enumeration</code> around a Java 2 collection
 * <code>Iterator</code>.
 * </p>
 * <p>
 * Constructors are provided to easily create such wrappers.
 * </p>
 * <p>
 * This class is based on code in Apache Tomcat.
 * </p>
 *
 * @author Craig McClanahan
 * @author Andrey Grebnev
 */
public class Enumerator<T> implements Enumeration<T> {

	/**
	 * The <code>Iterator</code> over which the <code>Enumeration</code> represented by
	 * this class actually operates.
	 */
	@SuppressWarnings("NullAway")
	private Iterator<T> iterator = null;

	/**
	 * Return an Enumeration over the values of the specified Collection.
	 * @param collection Collection whose values should be enumerated
	 */
	public Enumerator(Collection<T> collection) {
		this(collection.iterator());
	}

	/**
	 * Return an Enumeration over the values of the specified Collection.
	 * @param collection Collection whose values should be enumerated
	 * @param clone true to clone iterator
	 */
	public Enumerator(Collection<T> collection, boolean clone) {
		this(collection.iterator(), clone);
	}

	/**
	 * Return an Enumeration over the values returned by the specified Iterator.
	 * @param iterator Iterator to be wrapped
	 */
	public Enumerator(Iterator<T> iterator) {
		this.iterator = iterator;
	}

	/**
	 * Return an Enumeration over the values returned by the specified Iterator.
	 * @param iterator Iterator to be wrapped
	 * @param clone true to clone iterator
	 */
	public Enumerator(Iterator<T> iterator, boolean clone) {
		if (!clone) {
			this.iterator = iterator;
		}
		else {
			List<T> list = new ArrayList<>();
			while (iterator.hasNext()) {
				list.add(iterator.next());
			}
			this.iterator = list.iterator();
		}
	}

	/**
	 * Return an Enumeration over the values of the specified Map.
	 * @param map Map whose values should be enumerated
	 */
	public Enumerator(Map<?, T> map) {
		this(map.values().iterator());
	}

	/**
	 * Return an Enumeration over the values of the specified Map.
	 * @param map Map whose values should be enumerated
	 * @param clone true to clone iterator
	 */
	public Enumerator(Map<?, T> map, boolean clone) {
		this(map.values().iterator(), clone);
	}

	/**
	 * Tests if this enumeration contains more elements.
	 * @return <code>true</code> if and only if this enumeration object contains at least
	 * one more element to provide, <code>false</code> otherwise
	 */
	@Override
	public boolean hasMoreElements() {
		return (this.iterator.hasNext());
	}

	/**
	 * Returns the next element of this enumeration if this enumeration has at least one
	 * more element to provide.
	 * @return the next element of this enumeration
	 * @exception NoSuchElementException if no more elements exist
	 */
	@Override
	public T nextElement() throws NoSuchElementException {
		return (this.iterator.next());
	}

}
