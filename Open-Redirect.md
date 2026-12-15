When reviewing redirect code, the core question is simple: **does the user control where the browser goes?** Below is a line-by-line walk through all four snippets in plain, clear language, written as an article rather than a formal report.

### Snippet 1: Wide Open to Any URL

This version takes whatever string is passed in `redirect` and hands it straight to the browser's `Location` header.   

PHP

```php
<?php

// Check that "redirect" exists in the query string and isn't an empty string
if (array_key_exists ("redirect", $_GET) && $_GET['redirect'] != "") {
	// Vulnerable: raw user input goes directly into the Location header, allowing external redirects
	header ("location: " . $_GET['redirect']);
	// Stop script execution so nothing else runs after sending the redirect header
	exit;
}

// Set a 500 Internal Server Error status when no valid redirect parameter was supplied
http_response_code (500);
?>
<!-- Show a plain error message to the user -->
<p>Missing redirect target.</p>
<?php
// End execution cleanly after rendering the message
exit;
?>
```

**What stands out:** There is zero checking on the destination. Anything from `[https://evil.example](https://evil.example)` to a malicious scheme works if the browser supports it.

### Snippet 2: Blocking Only `http://` and `https://`

Here, the code tries to stop external links by scanning for `http://` or `https://` (case-insensitive).   

PHP

```php
<?php

// Make sure "redirect" is present and non-empty before inspecting it
if (array_key_exists ("redirect", $_GET) && $_GET['redirect'] != "") {
	// Block strings containing "http://" or "https://" anywhere (case-insensitive)
	if (preg_match ("/http:\/\/|https:\/\//i", $_GET['redirect'])) {
		// Return a 500 status code when the regex matches
		http_response_code (500);
		?>
		<!-- Inform the user that full http(s) URLs are rejected -->
		<p>Absolute URLs not allowed.</p>
		<?php
		// Stop before any redirect can happen
		exit;
	} else {
		// Still unsafe: protocol-relative URLs like "//evil.example" bypass this check and redirect off-site
		header ("location: " . $_GET['redirect']);
		exit;
	}
}

// Handle missing or empty "redirect" input with a 500 response
http_response_code (500);
?>
<p>Missing redirect target.</p>
<?php
exit;
?>
```

**What stands out:** Blacklisting only `http://` and `https://` misses `//example.com`, which browsers treat as a link to `example.com` using the current page's scheme.

### Snippet 3: Checking Only for `"info.php"`

This snippet looks for the text `info.php` anywhere inside the `redirect` value.   

PHP

```php
<?php

// Confirm "redirect" is provided and not empty
if (array_key_exists ("redirect", $_GET) && $_GET['redirect'] != "") {
	// Weak check: only verifies that "info.php" appears somewhere in the string, not as the actual host/path
	if (strpos($_GET['redirect'], "info.php") !== false) {
		// Still vulnerable: an attacker can put "info.php" in a query string or fragment of an external URL
		header ("location: " . $_GET['redirect']);
		exit;
	} else {
		// Reject inputs that don't contain the substring "info.php"
		http_response_code (500);
		?>
		<p>You can only redirect to the info page.</p>
		<?php
		exit;
	}
}

// Fallback when "redirect" is missing or empty
http_response_code (500);
?>
<p>Missing redirect target.</p>
<?php
exit;
?>
```

**What stands out:** Substring checks like `strpos` do not parse URLs. Placing `info.php` after `?` or `#` on an external site satisfies the check while still sending the user off-site.

### Snippet 4: Numeric Allowlist with a Trap Case

Instead of letting users type a URL, this version expects a number and maps it through a `switch` statement.   

PHP

```php
<?php

// Start with an empty target so nothing redirects unless a known case matches
$target = "";

// Require "redirect" to exist and look numeric (note: is_numeric allows strings like "1 " or scientific notation)
if (array_key_exists ("redirect", $_GET) && is_numeric($_GET['redirect'])) {
	// Convert input to an integer and match against allowed IDs
	switch (intval ($_GET['redirect'])) {
		case 1:
			// Safe internal target for option 1
			$target = "info.php?id=1";
			break;
		case 2:
			// Safe internal target for option 2
			$target = "info.php?id=2";
			break;
		case 99:
			// Intentional/test risk: maps ID 99 to an external URL (digi.ninja)
			$target = "https://digi.ninja";
			break;
	}
	// If one of the switch cases set $target, send the redirect
	if ($target != "") {
		header ("location: " . $target);
		exit;
	} else {
		// Numeric input didn't match cases 1, 2, or 99 (and sends a 200 OK status by default)
		?>
		Unknown redirect target.
		<?php
		exit;
	}
}

// Shown when "redirect" is missing or not numeric (also sends default 200 OK status)
?>
Missing redirect target.
```

**What stands out:** Mapping numbers to destinations is a strong pattern against arbitrary open redirects, **except** `case 99` explicitly points to an external domain (`[https://digi.ninja](https://digi.ninja)`). Also notice that the error messages here don't set an HTTP error status code like `400` or `404` or `500`, so they return normal `200 OK` responses.

### Quick Takeaway for Code Reviews

Whenever you see `header("Location: ...")` in PHP, trace where the string comes from. Full URL blocklists and substring searches are easy to trick—mapping safe choices to fixed internal paths is much cleaner, provided no risky case (like `99` above) slips into the map.   