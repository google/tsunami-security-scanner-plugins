# GitLab CI/CD Onigmo Regex Compiler Integer Overflow RCE Detector (CVE-2026-97229)

This plugin detects **CVE-2026-97229**, a signed 32-bit integer overflow in
Ruby's Onigmo regular expression compiler (`compile_length_quantifier_node` and
`compile_quantifier_node`) reachable via GitLab CE/EE's CI/CD rule validator
(`Gitlab::Ci::Build::Rules::Rule::Clause.compile_regexp` in `19.2.0..19.2.7`,
`19.3.0..19.3.4`, and `19.4.0..19.4.1`).

## Detection Flow

1.  **GitLab Web Fingerprint**: Sends `GET /users/sign_in` and confirms Rails
    CSRF metadata paired with GitLab session/application markers before issuing
    any further requests.
2.  **Authentication & Ephemeral Resource Scope**:
    -   Checks a small bounded set of well-known GitLab default admin
        credentials (`root` / `admin`) and reuses an existing writable project
        when present.
    -   When `--cve-2026-97229-enable-self-registration=true` (or
        `plugins.google.detector.rce.cve202697229.enable_self_registration:
        true`) is configured, also permits creating and deleting an ephemeral
        private empty project in a `finally` block (either under authenticated
        default admin credentials when the instance has zero writable projects,
        or via an ephemeral self-registered user when open sign-up without
        administrator approval is active, deleting both project and user).
3.  **Non-Destructive Two-Probe CI Lint Differential**:
    -   Sends a benign `rules:exists:regexp` baseline (`^README\.md$`) to
        `POST /<project>/-/ci/lint` and requires structured JSON `valid: true`
        with job `tsunami_check`.
    -   Sends a 64-byte absent-operator inline-comment quantifier probe
        (`(?~(?:Ā[[:word:]][[:word:]][[:word:]][[:word:]]){0,100000(?#)})`),
        which invokes Onigmo's `compile_length_tree` before bytecode allocation.
        Vulnerable Onigmo overflows signed 32-bit `int` and returns
        `undefined error code` in `<2ms` without crashing; patched Onigmo
        compiles cleanly (`valid: true`).

## Build Command

Run `./gradlew jar` to build this plugin.
