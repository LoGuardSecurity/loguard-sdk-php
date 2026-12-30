# Changelog

## 1.2.0 - 2026-12-30

- HTTP integrations attach `meta.ctx`: keyed hashes of the session id and the user id (never the raw values), identical across all LoGuard SDKs.
- Includes the PHP runtime security advisory diagnostics and the standalone FPM bootstrap.
- `SDK_VERSION` now always equals the release tag; the release workflow refuses a mismatch.

## 1.0.3 - 2026-09-24

- Added an official standalone ZIP distribution for environments where Composer packages cannot be installed.

- Added a constrained local PSR-4 autoloader with no third-party runtime dependencies.

- Added standalone support to the durable spool worker while preserving Composer autoload resolution.

- Added archive integrity checks, content allowlisting and CI coverage across PHP 8.1–8.5.

- Documented local installation and SHA-256 verification; remote runtime loading from a CDN is explicitly unsupported.
## 1.0.2 - 2026-09-23

- HTTP middleware now emits generic `http_request` telemetry instead of selecting the detector-specific `http_error` type.
- Explicit application events such as `http_error` and `login_failed` remain unchanged.
- Spool delivery validates server `accepted` and `dropped` counts before removing queued events and reports policy drops accurately.

## 1.0.1 - 2026-09-23

- Fixed autoload resolution for the spool worker when the SDK is installed as a Composer dependency.
- Added a package-install regression test for the Composer binary.

## 1.0.0 - 2026-09-23

- Added injectable transport and event sink contracts.
- Added global metadata sanitization and event/request size limits.
- Added a durable, bounded filesystem spool and one-shot worker.
- Added framework-neutral HTTP request context, capture policy and event factory.
- Added PSR-15 and CodeIgniter 3 adapters; reduced Laravel middleware to an adapter.
- Hardened URL validation, retry/timeout bounds, redirect handling and response parsing.
- Made asynchronous capture fail-open for every throwable.
- Added PHP 8.1–8.5 CI coverage and tests for the new boundaries.

The default timeout is now 3 seconds and the default send attempt count is 2.
Applications that need the previous behavior can configure both values explicitly.
