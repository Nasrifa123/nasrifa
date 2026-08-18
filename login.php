<?php
/**
 * login.php  —  REFACTORED
 * ------------------------------------------------------------------
 * Key changes:
 *  - SECURITY: Removed plain-text password fallback ($password === $user['password'])
 *  - SECURITY: Added session_regenerate_id(true) to prevent session fixation
 *  - SECURITY: DB errors are logged, not leaked to user via URL
 *  - ARCHITECTURE: Uses header.php with $hide_chrome=true (no sidebar/topbar)
 *  - ARCHITECTURE: Tailwind CDN + custom <style> → centralized style.css
 *  - ARCHITECTURE: Custom toast JS → TF.toast() from app.js
 *  - ARCHITECTURE: Inline class swap JS → small data-role-toggle helper
 *  - PRESERVED: Premium dark glassmorphism design (now via .auth-* classes)
 *  - PRESERVED: Admin/Employee role tab switcher
 * ------------------------------------------------------------------
 */

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/core/auth.php';

// If already logged in, redirect to the correct dashboard
if (isset($_SESSION['role'])) {
    header('Location: ' . ($_SESSION['role'] === 'admin' ? 'admin/dashboard.php' : 'employee/dashboard.php'));
    exit();
}

// --- Process login form (logic secured) ----------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';      // don't trim passwords
    $role     = $_POST['role'] ?? 'employee';

    // Validate role value (defensive — never trust user input)
    if (!in_array($role, ['admin', 'employee'], true)) {
        $role = 'employee';
    }

    try {
        $stmt = $conn->prepare("SELECT * FROM users WHERE username = ? AND role = ? LIMIT 1");
        $stmt->execute([$username, $role]);
        $user = $stmt->fetch();

        // SECURE: only bcrypt verification — no plain-text fallback
        if ($user && password_verify($password, $user['password'])) {

            // Prevent session fixation: rotate the session ID on login
            session_regenerate_id(true);

            $_SESSION['id']        = $user['id'];
            $_SESSION['role']      = $user['role'];
            $_SESSION['username']  = $user['username'];
            $_SESSION['full_name'] = $user['full_name'];

            header('Location: ' . ($user['role'] === 'admin' ? 'admin/dashboard.php' : 'employee/dashboard.php'));
            exit();
        } else {
            // Generic error — don't reveal which field was wrong
            header('Location: login.php?error=invalid');
            exit();
        }
    } catch (PDOException $e) {
        // Log internally, show generic message to user
        error_log('[TaskFlow login] DB error: ' . $e->getMessage());
        header('Location: login.php?error=system');
        exit();
    }
}

// Auth pages set $hide_chrome = true so header.php skips the sidebar/topbar
$hide_chrome = true;
$page_title  = 'Sign In';
require_once __DIR__ . '/includes/header.php';
?>

<div class="auth-shell">
    <div class="auth-blob"></div>

    <div class="auth-card">
        <!-- Brand -->
        <div class="auth-brand">
            <div class="auth-brand__logo">
                <img src="<?= htmlspecialchars($BASE) ?>/assets/img/logo.png" alt="Xvintec logo">
            </div>
            <span class="auth-brand__name">Xvintec</span>
        </div>

        <!-- Heading -->
        <h1 class="auth-title">Welcome back</h1>
        <p class="auth-subtitle">Sign in to your workspace</p>

        <!-- Login form -->
        <form method="POST" action="login.php" id="loginForm">
            <input type="hidden" name="role" id="userRole" value="admin">

            <!-- Role tabs -->
            <div class="auth-tabs" role="tablist">
                <button type="button" class="auth-tab is-active" data-role="admin" role="tab">
                    <i class="fa-solid fa-user-shield"></i><span>Admin</span>
                </button>
                <button type="button" class="auth-tab" data-role="employee" role="tab">
                    <i class="fa-solid fa-user"></i><span>Employee</span>
                </button>
            </div>

            <!-- Username -->
            <div class="form-row">
                <label class="label" for="username">Username</label>
                <div class="auth-input-wrap">
                    <span class="auth-input-icon"><i class="fa-regular fa-user"></i></span>
                    <input type="text" id="username" name="username" class="input"
                           placeholder="e.g. john.doe" required autocomplete="username">
                </div>
            </div>

            <!-- Password -->
            <div class="form-row" style="margin-bottom: 0;">
                <label class="label" for="password">Password</label>
                <div class="auth-input-wrap">
                    <span class="auth-input-icon"><i class="fa-solid fa-lock"></i></span>
                    <input type="password" id="password" name="password" class="input"
                           placeholder="••••••••" required autocomplete="current-password">
                </div>
            </div>

            <button type="submit" class="btn btn-primary" data-loading-text="Signing in...">
                <i class="fa-solid fa-arrow-right-to-bracket"></i> Sign in
            </button>
        </form>

        <!-- Footer link -->
        <div class="auth-footer">
            Don't have an account?
            <a href="register.php">Create an account</a>
        </div>
    </div>
</div>

<!-- Page-specific JS: role tab switcher + show toast on URL params -->
<script>
(function () {
    // Role tab switching
    var tabs = document.querySelectorAll('.auth-tab');
    var roleInput = document.getElementById('userRole');
    tabs.forEach(function (tab) {
        tab.addEventListener('click', function () {
            tabs.forEach(function (t) { t.classList.remove('is-active'); });
            tab.classList.add('is-active');
            roleInput.value = tab.getAttribute('data-role');
        });
    });

    // Show toast based on ?error= or ?success= URL params (uses centralized TF.toast)
    var params = new URLSearchParams(window.location.search);
    var errorVal = params.get('error');
    var successVal = params.get('success');

    if (errorVal === 'invalid') {
        TF.toast('Invalid credentials', { type: 'danger', body: 'Username, password, or role is incorrect.' });
    } else if (errorVal === 'system') {
        TF.toast('System error', { type: 'danger', body: 'Something went wrong. Please try again later.' });
    } else if (errorVal) {
        TF.toast('Sign-in failed', { type: 'danger', body: decodeURIComponent(errorVal) });
    }

    if (successVal === 'logout') {
        TF.toast('Signed out', { type: 'info', body: 'You have been logged out successfully.' });
    } else if (successVal === 'welcome') {
        TF.toast('Welcome!', { type: 'success', body: 'Your account is ready. Please sign in.' });
    } else if (successVal) {
        TF.toast('Success', { type: 'success', body: decodeURIComponent(successVal) });
    }
})();
</script>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
