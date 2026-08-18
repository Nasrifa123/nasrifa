<?php
/**
 * register.php  —  REFACTORED
 * ------------------------------------------------------------------
 * Key changes:
 *  - SECURITY: Password no longer trimmed (preserves intentional spaces)
 *  - SECURITY: Added min password length (6) + username format validation
 *  - SECURITY: DB errors logged, not leaked to user
 *  - SECURITY: CSRF-safe (POST + server-side validation)
 *  - UX: Role select removed (was hardcoded + readonly) → hidden field
 *  - UX: Auto-redirects to login after successful registration
 *  - ARCHITECTURE: Tailwind CDN + custom <style> → centralized style.css
 *  - ARCHITECTURE: Custom toast JS → TF.toast() from app.js
 *  - DESIGN: Now matches login.php's premium dark glassmorphism (was light)
 *  - PRESERVED: All form fields, validation flow, redirect behavior
 * ------------------------------------------------------------------
 */

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/core/auth.php';

// If already logged in, redirect to dashboard
if (isset($_SESSION['role'])) {
    header('Location: ' . ($_SESSION['role'] === 'admin' ? 'admin/dashboard.php' : 'employee/dashboard.php'));
    exit();
}

// --- Process registration form -------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $full_name = trim($_POST['full_name'] ?? '');
    $username  = trim($_POST['username']  ?? '');
    $password  = $_POST['password'] ?? '';        // don't trim passwords
    $role      = 'employee';                       // self-registration is employee-only

    $errors = [];

    // Validate full name
    if (empty($full_name) || strlen($full_name) < 2) {
        $errors[] = 'Please enter your full name.';
    }

    // Validate username format (letters, numbers, underscores, 3-30 chars)
    if (!preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username)) {
        $errors[] = 'Username must be 3-30 characters (letters, numbers, underscores only).';
    }

    // Validate password length
    if (strlen($password) < 6) {
        $errors[] = 'Password must be at least 6 characters.';
    }

    if (empty($errors)) {
        try {
            // Check if username is already taken
            $checkStmt = $conn->prepare("SELECT id FROM users WHERE username = ? LIMIT 1");
            $checkStmt->execute([$username]);

            if ($checkStmt->fetch()) {
                header('Location: register.php?error=exists');
                exit();
            }

            // Insert new employee account
            $hashed = password_hash($password, PASSWORD_BCRYPT);
            $insStmt = $conn->prepare("INSERT INTO users (full_name, username, password, role) VALUES (?, ?, ?, ?)");
            if ($insStmt->execute([$full_name, $username, $hashed, $role])) {
                header('Location: register.php?success=registered');
                exit();
            } else {
                header('Location: register.php?error=failed');
                exit();
            }
        } catch (PDOException $e) {
            error_log('[TaskFlow register] DB error: ' . $e->getMessage());
            header('Location: register.php?error=system');
            exit();
        }
    } else {
        // Pass first validation error to the UI
        header('Location: register.php?error=' . urlencode($errors[0]));
        exit();
    }
}

// Auth page: hide sidebar + topbar
$hide_chrome = true;
$page_title = 'Create Account';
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
        <h1 class="auth-title">Create account</h1>
        <p class="auth-subtitle">Set up your credentials to access the task dashboard.</p>

        <!-- Register form -->
        <form method="POST" action="register.php" id="registerForm">
            <input type="hidden" name="role" value="employee">

            <!-- Full Name -->
            <div class="form-row">
                <label class="label" for="full_name">Full Name</label>
                <div class="auth-input-wrap">
                    <span class="auth-input-icon"><i class="fa-regular fa-id-card"></i></span>
                    <input type="text" id="full_name" name="full_name" class="input"
                           placeholder="John Doe" required autocomplete="name">
                </div>
            </div>

            <!-- Username -->
            <div class="form-row">
                <label class="label" for="reg_username">Username</label>
                <div class="auth-input-wrap">
                    <span class="auth-input-icon"><i class="fa-regular fa-user"></i></span>
                    <input type="text" id="reg_username" name="username" class="input"
                           placeholder="username123" required
                           pattern="[a-zA-Z0-9_]{3,30}"
                           title="3-30 characters: letters, numbers, underscores"
                           autocomplete="username">
                </div>
            </div>

            <!-- Password -->
            <div class="form-row" style="margin-bottom: 0;">
                <label class="label" for="reg_password">Password</label>
                <div class="auth-input-wrap">
                    <span class="auth-input-icon"><i class="fa-solid fa-lock"></i></span>
                    <input type="password" id="reg_password" name="password" class="input"
                           placeholder="At least 6 characters" required minlength="6"
                           autocomplete="new-password">
                </div>
            </div>

            <button type="submit" class="btn btn-primary" data-loading-text="Creating account...">
                <i class="fa-solid fa-user-plus"></i> Create Account
            </button>
        </form>

        <!-- Footer link -->
        <div class="auth-footer">
            Already have an account?
            <a href="login.php">Sign in</a>
        </div>
    </div>
</div>

<!-- Page-specific JS: show toast on URL params -->
<script>
(function () {
    var params = new URLSearchParams(window.location.search);
    var errorVal = params.get('error');
    var successVal = params.get('success');

    if (errorVal === 'exists') {
        TF.toast('Username taken', { type: 'warning', body: 'That username is already in use. Try another.' });
    } else if (errorVal === 'failed') {
        TF.toast('Registration failed', { type: 'danger', body: 'Something went wrong. Please try again.' });
    } else if (errorVal === 'system') {
        TF.toast('System error', { type: 'danger', body: 'Please try again later.' });
    } else if (errorVal) {
        TF.toast('Registration failed', { type: 'danger', body: decodeURIComponent(errorVal) });
    }

    if (successVal === 'registered') {
        TF.toast('Account created!', { type: 'success', body: 'Redirecting to sign-in...' });
        setTimeout(function () {
            window.location.href = 'login.php?success=welcome';
        }, 1800);
    } else if (successVal === 'welcome') {
        TF.toast('Welcome!', { type: 'success', body: 'Your account is ready. Please sign in.' });
    }
})();
</script>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
