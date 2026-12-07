<?php

require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/xssDefense.inc.php';
xssSendSecurityHeaders();

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	// Defense-in-depth: DOM allowlist sanitization + context-aware HTML encoding + strict CSP
	$html .= xssRenderSafeGreeting( (string) $_GET[ 'name' ] );
}

?>
