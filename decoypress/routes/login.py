"""wp-login.php: the login form, lost password, and logging out."""

from __future__ import annotations

from urllib.parse import quote

from markupsafe import Markup, escape


def set_cookie(response, cfg, name, value, path="/", *, http_only=False, expire=False):
    cookie = f"{name}={value}"
    if expire:
        cookie += "; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0"
    cookie += f"; path={path}"
    if cfg.secure:
        cookie += "; secure"
    if http_only:
        cookie += "; HttpOnly"
    response.headers.append("Set-Cookie", cookie)


def route(hp, hit):
    if hit.path == "/login" or hit.path == "/login/":
        return hp.redirect("/wp-login.php")
    if hit.path != "/wp-login.php":
        return None
    hit.tag("login-page", "probe")
    action = hit.param("action") or "login"
    if action in ("lostpassword", "retrievepassword"):
        return _lost_password(hp, hit)
    if action == "register":
        hit.tag("registration-attempt", "attack" if hit.method == "POST" else "probe")
        return hp.redirect("/wp-login.php?registration=disabled")
    if action == "logout":
        response = hp.redirect("/wp-login.php?loggedout=true&wp_lang=en_US")
        for name, _, path in hp.auth.cookies(hp.cfg.users[0]):
            set_cookie(response, hp.cfg, name, "%20", path, expire=True)
        return response
    if action in ("rp", "resetpass"):
        return hp.redirect("/wp-login.php?action=lostpassword&error=invalidkey")
    return _login(hp, hit)


def safe_target(hp, target: str) -> str:
    """Only ever redirect to ourselves: the honeypot must not be an open redirect."""
    if target.startswith(hp.cfg.url + "/"):
        return target
    if target.startswith("/") and not target.startswith(("//", "/\\")):
        return target
    return hp.cfg.url + "/wp-admin/"


def _login(hp, hit):
    cfg = hp.cfg
    errors, message, username = [], "", ""
    redirect_to = hit.param("redirect_to") or cfg.url + "/wp-admin/"

    if hit.method == "POST" and ("log" in hit.form or "pwd" in hit.form):
        username, password = hit.form.get("log", "").strip(), hit.form.get("pwd", "")
        user = hp.auth.attempt(hit, username, password, "wp-login")
        if user:
            response = hp.redirect(quote(safe_target(hp, redirect_to), safe="/:?&=%#+"))
            for name, value, path in hp.auth.cookies(user, "rememberme" in hit.form):
                set_cookie(response, cfg, name, value, path, http_only=True)
            return response
        errors = _login_errors(cfg, username, password)
        if cfg.user(username) is None:
            username = ""
    elif hit.query.get("loggedout"):
        message = "You are now logged out."
    elif hit.query.get("registration") == "disabled":
        errors = [Markup("<strong>Error:</strong> User registration is currently not allowed.")]
    elif hit.query.get("checkemail") == "confirm":
        message = Markup(
            "Check your email for the confirmation link, then visit the "
            f'<a href="{cfg.url}/wp-login.php">login page</a>.'
        )

    response = hp.render(
        "login.html",
        nocache=True,
        headers={
            "X-Frame-Options": "SAMEORIGIN",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
        view="login",
        heading="Log In",
        errors=errors,
        message=message,
        username=username,
        redirect_to=redirect_to,
    )
    set_cookie(response, cfg, "wordpress_test_cookie", "WP%20Cookie%20check", http_only=True)
    return response


def _login_errors(cfg, username, password):
    errors = []
    if not username:
        errors.append(Markup("<strong>Error:</strong> The username field is empty."))
    if not password:
        errors.append(Markup("<strong>Error:</strong> The password field is empty."))
    if errors:
        return errors
    lost = f'{cfg.url}/wp-login.php?action=lostpassword'
    if user := cfg.user(username):
        return [
            Markup("<strong>Error:</strong> The password you entered for the username <strong>")
            + escape(user.login)
            + Markup(f'</strong> is incorrect. <a href="{lost}">Lost your password?</a>')
        ]
    if "@" in username:
        return [Markup("<strong>Error:</strong> Unknown email address. Check again or try your username.")]
    return [
        Markup("<strong>Error:</strong> The username <strong>")
        + escape(username)
        + Markup(
            "</strong> is not registered on this site. If you are unsure of your username, "
            "try your email address instead."
        )
    ]


def _lost_password(hp, hit):
    errors = []
    if hit.method == "POST":
        hit.tag("password-reset-attempt", "attack")
        username = hit.form.get("user_login", "").strip()
        if hp.cfg.user(username):
            return hp.redirect("/wp-login.php?checkemail=confirm")
        errors = [
            Markup("<strong>Error:</strong> There is no account with that username or email address.")
            if username
            else Markup("<strong>Error:</strong> Please enter a username or email address.")
        ]
    elif hit.query.get("error") == "invalidkey":
        errors = [
            Markup(
                "<strong>Error:</strong> Your password reset link appears to be invalid. "
                "Please request a new link below."
            )
        ]
    return hp.render(
        "login.html",
        nocache=True,
        headers={"X-Frame-Options": "SAMEORIGIN"},
        view="lostpassword",
        heading="Lost Password",
        errors=errors,
        message=""
        if errors
        else "Please enter your username or email address. You will receive an email message "
        "with instructions on how to reset your password.",
        username="",
        redirect_to="",
    )
