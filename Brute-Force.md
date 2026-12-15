# Secure Code Review: Authentication & Login Implementations

When reviewing authentication handlers, four core areas matter most: **transport method and CSRF protection**, **SQL query construction**, **password hashing and lockout controls**, and **safe HTML output**. Below is a line-by-line review of the four login snippets in plain, article-style language.

---

## 1. Basic GET Login Without Validation or Throttling

This implementation reads credentials directly from `GET`, builds a raw SQL query, hashes passwords with MD5, and returns responses immediately with no CSRF token or rate limiting.

```php
<?php

// Trigger authentication when the GET "Login" parameter is present
if( isset( $_GET[ 'Login' ] ) ) {
	// Read raw username from the query string with no sanitization or CSRF check
	$user = $_GET[ 'username' ];

	// Read raw password and hash it using unsalted MD5
	$pass = $_GET[ 'password' ];
	$pass = md5( $pass );

	// Concatenate $user directly into the SQL string (SQL injection risk)
	$query  = "SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';";
	// Execute query and expose raw database errors via die() on failure
	$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );

	// Verify that exactly one user record matched
	if( $result && mysqli_num_rows( $result ) == 1 ) {
		// Fetch the user's profile row and avatar path
		$row    = mysqli_fetch_assoc( $result );
		$avatar = $row["avatar"];

		// Render unescaped $user and $avatar into HTML (XSS risk)
		$html .= "<p>Welcome to the password protected area {$user}</p>";
		$html .= "<img src=\"{$avatar}\" />";
	}
	else {
		// Return failure immediately with no delay, lockout, or logging
		$html .= "<pre><br />Username and/or password incorrect.</pre>";
	}

	// Close the active MySQLi connection
	((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);
}

?>
```

**Review Summary:** Sending credentials over `GET` exposes them in URLs and server logs, string concatenation allows SQL injection, and the lack of throttling or tokens leaves the endpoint wide open to automated guessing.

---

## 2. Escaped GET Login with a Fixed Delay

This version adds `mysqli_real_escape_string` and a fixed 2-second `sleep()` on failed attempts, while keeping the rest of the structure intact.

```php
<?php

// Trigger authentication when the GET "Login" parameter is present
if( isset( $_GET[ 'Login' ] ) ) {
	// Read username from GET and escape SQL special characters using the active connection
	$user = $_GET[ 'username' ];
	$user = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $user ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));

	// Read password from GET, escape it, and hash with unsalted MD5
	$pass = $_GET[ 'password' ];
	$pass = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $pass ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));
	$pass = md5( $pass );

	// Interpolate escaped values into the SQL query and print DB errors on failure
	$query  = "SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';";
	$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );

	// Check for a single matching user row
	if( $result && mysqli_num_rows( $result ) == 1 ) {
		// Extract avatar and render unescaped output into HTML
		$row    = mysqli_fetch_assoc( $result );
		$avatar = $row["avatar"];

		$html .= "<p>Welcome to the password protected area {$user}</p>";
		$html .= "<img src=\"{$avatar}\" />";
	}
	else {
		// Pause execution for 2 seconds before returning the generic error
		sleep( 2 );
		$html .= "<pre><br />Username and/or password incorrect.</pre>";
	}

	// Close the MySQLi connection
	((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);
}

?>
```

**Review Summary:** Escaping reduces basic quote-based SQL injection if connection charsets match, and `sleep(2)` slightly slows single-threaded scripts, but parallel requests bypass a simple sleep, and credentials still travel via `GET`.

---

## 3. Anti-CSRF Token + Random Delay

This version introduces session token verification (`checkToken` / `generateSessionToken`) and randomizes the failure delay between 0 and 3 seconds.

```php
<?php

// Run when the GET "Login" parameter is submitted
if( isset( $_GET[ 'Login' ] ) ) {
	// Verify that the submitted Anti-CSRF token matches the session token
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );

	// Read username, strip backslashes, and escape for MySQLi
	$user = $_GET[ 'username' ];
	$user = stripslashes( $user );
	$user = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $user ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));

	// Read password, strip backslashes, escape, and hash with MD5
	$pass = $_GET[ 'password' ];
	$pass = stripslashes( $pass );
	$pass = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $pass ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));
	$pass = md5( $pass );

	// Run interpolated SQL query and halt with raw DB error details if it fails
	$query  = "SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';";
	$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );

	// Confirm a single user record was returned
	if( $result && mysqli_num_rows( $result ) == 1 ) {
		// Fetch avatar and display unescaped username and image source
		$row    = mysqli_fetch_assoc( $result );
		$avatar = $row["avatar"];

		$html .= "<p>Welcome to the password protected area {$user}</p>";
		$html .= "<img src=\"{$avatar}\" />";
	}
	else {
		// Sleep for a random 0–3 second interval on failure
		sleep( rand( 0, 3 ) );
		$html .= "<pre><br />Username and/or password incorrect.</pre>";
	}

	// Close the MySQLi connection
	((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);
}

// Generate a fresh Anti-CSRF session token for the next form render
generateSessionToken();

?>
```

**Review Summary:** Requiring a fresh token forces automated tools to fetch and parse the form before each submission, raising friction, though `GET` transport, MD5 hashing, and non-parameterized queries remain weak points.

---

## 4. POST Transport, Prepared Statements, and Account Lockout

This implementation switches to `POST`, uses PDO prepared statements, and enforces a temporary account lockout after repeated failures.

```php
<?php

// Require POST submission with Login, username, and password fields present
if( isset( $_POST[ 'Login' ] ) && isset ($_POST['username']) && isset ($_POST['password']) ) {
	// Validate Anti-CSRF token
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );

	// Read and clean username and password; hash password with MD5
	$user = $_POST[ 'username' ];
	$user = stripslashes( $user );
	$user = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $user ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));

	$pass = $_POST[ 'password' ];
	$pass = stripslashes( $pass );
	$pass = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $pass ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));
	$pass = md5( $pass );

	// Define lockout rules: max 3 failed attempts and a 15-minute cooldown
	$total_failed_login = 3;
	$lockout_time       = 15;
	$account_locked     = false;

	// Fetch failed_login counter and last_login timestamp using a parameterized query
	$data = $db->prepare( 'SELECT failed_login, last_login FROM users WHERE user = (:user) LIMIT 1;' );
	$data->bindParam( ':user', $user, PDO::PARAM_STR );
	$data->execute();
	$row = $data->fetch();

	// Evaluate whether the account has reached the failure threshold
	if( ( $data->rowCount() == 1 ) && ( $row[ 'failed_login' ] >= $total_failed_login ) )  {
		// Calculate lockout expiration (last_login + 15 minutes in seconds)
		$last_login = strtotime( $row[ 'last_login' ] );
		$timeout    = $last_login + ($lockout_time * 60);
		$timenow    = time();

		// Lock the account if the current time is still within the cooldown window
		if( $timenow < $timeout ) {
			$account_locked = true;
		}
	}

	// Check username and password hash via PDO prepared statement
	$data = $db->prepare( 'SELECT * FROM users WHERE user = (:user) AND password = (:password) LIMIT 1;' );
	$data->bindParam( ':user', $user, PDO::PARAM_STR);
	$data->bindParam( ':password', $pass, PDO::PARAM_STR );
	$data->execute();
	$row = $data->fetch();

	// Grant access only if credentials match AND the account is not locked
	if( ( $data->rowCount() == 1 ) && ( $account_locked == false ) ) {
		// Retrieve profile metadata
		$avatar       = $row[ 'avatar' ];
		$failed_login = $row[ 'failed_login' ];
		$last_login   = $row[ 'last_login' ];

		// Render welcome message and avatar (should still be HTML-escaped)
		$html .= "<p>Welcome to the password protected area <em>{$user}</em></p>";
		$html .= "<img src=\"{$avatar}\" />";

		// Alert the user if prior failed attempts exceeded the lockout threshold
		if( $failed_login >= $total_failed_login ) {
			$html .= "<p><em>Warning</em>: Someone might of been brute forcing your account.</p>";
			$html .= "<p>Number of login attempts: <em>{$failed_login}</em>.<br />Last login attempt was at: <em>{$last_login}</em>.</p>";
		}

		// Reset failed_login counter back to 0 upon successful login
		$data = $db->prepare( 'UPDATE users SET failed_login = "0" WHERE user = (:user) LIMIT 1;' );
		$data->bindParam( ':user', $user, PDO::PARAM_STR );
		$data->execute();
	} else {
		// Introduce a 2–4 second random delay on failed or locked attempts
		sleep( rand( 2, 4 ) );

		// Display a unified error message to avoid revealing whether the account exists or is locked
		$html .= "<pre><br />Username and/or password incorrect.<br /><br/>Alternative, the account has been locked because of too many failed logins.<br />If this is the case, <em>please try again in {$lockout_time} minutes</em>.</pre>";

		// Increment the failed_login counter for the target username
		$data = $db->prepare( 'UPDATE users SET failed_login = (failed_login + 1) WHERE user = (:user) LIMIT 1;' );
		$data->bindParam( ':user', $user, PDO::PARAM_STR );
		$data->execute();
	}

	// Update last_login timestamp for the submitted username
	$data = $db->prepare( 'UPDATE users SET last_login = now() WHERE user = (:user) LIMIT 1;' );
	$data->bindParam( ':user', $user, PDO::PARAM_STR );
	$data->execute();
}

// Rotate Anti-CSRF session token
generateSessionToken();

?>
```

**Review Summary:** Parameterized queries, `POST` transport, unified error messages, and time-based lockout controls provide strong defenses. To harden it further for production, replace `md5()` with `password_hash()` / `password_verify()`, escape HTML output with `htmlspecialchars()`, and avoid resetting `last_login` on failed attempts while already locked (which can extend a lockout indefinitely).