<?php
/**
 * logout.php  —  REFACTORED
 * ------------------------------------------------------------------
 * Clean session destruction + redirect to login with logout toast.
 * Improvements:
 *  - Uses centralized session bootstrap (via auth.php)
 *  - Redirects with ?success=logout so login.php can show toast
 *  - Same security best practices (cookie wipe + session_destroy)
 * ------------------------------------------------------------------
 */

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/core/auth.php';

// Clear all session variables
$_SESSION = array();

// Wipe the session cookie from the browser
if (ini_get("session.use_cookies")) {
    $params = session_get_cookie_params();
    setcookie(
        session_name(),
        '',
        time() - 42000,
        $params["path"],
        $params["domain"],
        $params["secure"],
        $params["httponly"]
    );
}

// Destroy the session on the server
session_destroy();

// Redirect to login with a logout flag for the toast notification
header("Location: login.php?success=logout");
exit();
