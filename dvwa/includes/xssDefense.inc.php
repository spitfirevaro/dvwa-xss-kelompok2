<?php
/**
 * Alternative Defense-in-Depth XSS Mitigation Library (Kelompok 2)
 *
 * Implements three complementary layers distinct from DVWA's single-call
 * htmlspecialchars() in Impossible mode:
 *   1. DOM-based HTML Allowlist Sanitizer (libxml2 DOMDocument)
 *   2. Context-Aware Output Encoding (HTML body, Attribute, JS, URL)
 *   3. Strict Content Security Policy (CSP) with per-request nonce & security headers
 */

if ( !defined( 'DVWA_WEB_PAGE_TO_ROOT' ) ) {
	die( 'DVWA System error - WEB_PAGE_TO_ROOT undefined' );
}

/**
 * Generate or return the per-request cryptographic CSP nonce.
 */
function xssGetCspNonce(): string {
	static $nonce = null;
	if ( $nonce === null ) {
		$nonce = base64_encode( random_bytes( 16 ) );
	}
	return $nonce;
}

/**
 * Send strict Content-Security-Policy and hardening HTTP response headers.
 */
function xssSendSecurityHeaders(): void {
	if ( headers_sent() ) {
		return;
	}

	$nonce = xssGetCspNonce();
	$csp = implode( '; ', array(
		"default-src 'self'",
		"script-src 'self' 'nonce-{$nonce}'",
		"style-src 'self'",
		"img-src 'self'",
		"object-src 'none'",
		"base-uri 'self'",
		"frame-ancestors 'none'",
		"form-action 'self'",
	) );

	header( "Content-Security-Policy: {$csp}" );
	header( "X-Content-Type-Options: nosniff" );
	header( "X-Frame-Options: DENY" );
	header( "Referrer-Policy: strict-origin-when-cross-origin" );
}

/**
 * Layer 1: DOM-based HTML Allowlist Sanitizer.
 * Parses HTML via libxml2 DOMDocument, strips executable containers completely
 * (script, svg, iframe, object, embed, style, math), removes non-allowlisted
 * tags, and eliminates all on* event handlers and unsafe URI schemes.
 *
 * @param string   $rawInput    Untrusted user input
 * @param string[] $allowedTags Allowlisted HTML tag names (empty = plain text only)
 */
function xssSanitizeHtmlAllowlist( string $rawInput, array $allowedTags = array() ): string {
	if ( $rawInput === '' ) {
		return '';
	}

	$executableTags = array(
		'script', 'style', 'iframe', 'object', 'embed',
		'svg', 'math', 'noscript', 'template', 'applet',
	);
	$allowedAttrs = array( 'title', 'class' );

	$prevUseErrors = libxml_use_internal_errors( true );
	$dom = new DOMDocument( '1.0', 'UTF-8' );
	$wrapped = '<?xml encoding="utf-8" ?><div id="__xss_root__">' . $rawInput . '</div>';
	$dom->loadHTML( $wrapped, LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD | LIBXML_NONET );
	libxml_clear_errors();
	libxml_use_internal_errors( $prevUseErrors );

	$xpath = new DOMXPath( $dom );
	$nodes = $xpath->query( '//*' );
	if ( $nodes !== false ) {
		// Walk in reverse document order so node removal/replacement stays valid
		for ( $i = $nodes->length - 1; $i >= 0; $i-- ) {
			$node = $nodes->item( $i );
			if ( !( $node instanceof DOMElement ) ) {
				continue;
			}
			$tag = strtolower( $node->tagName );
			if ( $tag === 'div' && $node->getAttribute( 'id' ) === '__xss_root__' ) {
				continue;
			}

			if ( in_array( $tag, $executableTags, true ) ) {
				if ( $node->parentNode ) {
					$node->parentNode->removeChild( $node );
				}
				continue;
			}

			if ( !in_array( $tag, $allowedTags, true ) ) {
				// Unwrap safe text descendants while dropping unsafe element & attributes
				if ( $node->parentNode ) {
					while ( $node->firstChild ) {
						$node->parentNode->insertBefore( $node->firstChild, $node );
					}
					$node->parentNode->removeChild( $node );
				}
				continue;
			}

			// Filter attributes on allowlisted elements
			if ( $node->hasAttributes() ) {
				$attrNames = array();
				foreach ( $node->attributes as $attr ) {
					$attrNames[] = $attr->nodeName;
				}
				foreach ( $attrNames as $attrName ) {
					$lowerAttr = strtolower( $attrName );
					$attrVal   = $node->getAttribute( $attrName );
					if ( strpos( $lowerAttr, 'on' ) === 0
						|| !in_array( $lowerAttr, $allowedAttrs, true )
						|| preg_match( '/^\s*(javascript|vbscript|data):/i', $attrVal ) ) {
						$node->removeAttribute( $attrName );
					}
				}
			}
		}
	}

	$root = $dom->getElementById( '__xss_root__' );
	if ( !$root ) {
		return '';
	}

	if ( empty( $allowedTags ) ) {
		return trim( $root->textContent );
	}

	$sanitized = '';
	foreach ( $root->childNodes as $child ) {
		$sanitized .= $dom->saveHTML( $child );
	}
	return trim( $sanitized );
}

/**
 * Layer 2: Context-Aware Output Encoders.
 */
function xssEncodeHtml( string $value ): string {
	return htmlspecialchars( $value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8' );
}

function xssEncodeAttr( string $value ): string {
	return htmlspecialchars( $value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8' );
}

function xssEncodeJs( $value ): string {
	return json_encode(
		$value,
		JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP | JSON_THROW_ON_ERROR
	);
}

/**
 * Unified defense entrypoint for Reflected XSS greeting output.
 */
function xssRenderSafeGreeting( string $rawName ): string {
	$sanitized = xssSanitizeHtmlAllowlist( $rawName, array() );
	$encoded   = xssEncodeHtml( $sanitized );
	return "<pre>Hello {$encoded}</pre>";
}
?>
