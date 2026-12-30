/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher

/**
 * A Kotlin DSL to configure the [ServerHttpSecurity] Content-Security-Policy header using
 * idiomatic Kotlin code.
 *
 * @author Eleftheria Stein
 * @author Ziqin Wang
 * @since 5.4
 */
@ServerSecurityMarker
class ServerContentSecurityPolicyDsl {
    /**
     * The security policy directive(s) to be used in the response header.
     * The `policyDirectives` may contain `{nonce}` as placeholders for a generated
     * secure random nonce, e.g., `script-src 'self' 'nonce-{nonce}'`.
     */
    var policyDirectives: String? = null

    /** Includes the `Content-Security-Policy-Report-Only` header in the response. */
    var reportOnly: Boolean? = null

    /**
     * The name of the request attribute for the generated nonce. Views can read this
     * attribute to render the nonce in HTML.
     * @since 7.2
     */
    var nonceAttributeName: String? = null

    /**
     * The [ServerWebExchangeMatcher] to use for determining when CSP should be applied.
     * The default is to enable CSP in every response if [ServerHeadersDsl.contentSecurityPolicy]
     * is configured.
     * @since 7.2
     * @see exchangeMatchers
     */
    var exchangeMatcher: ServerWebExchangeMatcher? = null
        set(value) {
            field = value
            exchangeMatcherPatterns = null
        }

    private var exchangeMatcherPatterns: Array<out String>? = null

    /**
     * Specify the matching path patterns for determining when CSP should be applied.
     * The default is to enable CSP in every response if [ServerHeadersDsl.contentSecurityPolicy]
     * is configured.
     * @param pathPatterns the path patterns to be matched with a
     * [org.springframework.security.web.server.util.matcher.PathPatternParserServerWebExchangeMatcher]
     * @since 7.2
     * @see exchangeMatcher
     */
    fun exchangeMatchers(vararg pathPatterns: String) {
        exchangeMatcher = null
        exchangeMatcherPatterns = pathPatterns
    }

    internal fun get(): (ServerHttpSecurity.HeaderSpec.ContentSecurityPolicySpec) -> Unit {
        return { contentSecurityPolicy ->
            policyDirectives?.also {
                contentSecurityPolicy.policyDirectives(policyDirectives)
            }
            reportOnly?.also {
                contentSecurityPolicy.reportOnly(reportOnly!!)
            }
            nonceAttributeName?.also(contentSecurityPolicy::nonceAttributeName)
            exchangeMatcher?.also(contentSecurityPolicy::exchangeMatcher)
            exchangeMatcherPatterns?.also(contentSecurityPolicy::exchangeMatchers)
        }
    }
}
