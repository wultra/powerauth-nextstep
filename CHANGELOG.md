# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [Unreleased]


## [2.3.0] - 2026-12-23

### Added

- Added verification tracking (`verificationMethod`, `timestampVerified`) to user contacts [(#80)](https://github.com/wultra/powerauth-nextstep/issues/80)
- Added an OTP contact verification flow (`POST /user/contact/verification/start` and `/confirm`), with OTPs marked by a new `otp_purpose` (`GENERIC`, `OPERATION`, `CONTACT_VERIFICATION`) [(#80)](https://github.com/wultra/powerauth-nextstep/issues/80) [(#88)](https://github.com/wultra/powerauth-nextstep/issues/88)


### Changed

- Changed Docker images to be based on the Wultra base image [(#63)](https://github.com/wultra/powerauth-nextstep/issues/63)
- Updated the Docker base images to `jre-semeru-25-liquibase-4_10` and `jre-semeru-25_9` with glibc security fixes and the JVM DNS cache TTL set to 30 seconds
- Updated the JDBC drivers bundled in the Docker images: PostgreSQL 42.7.15 and Oracle 23.26.4; the PostgreSQL `ssl` property now accepts only `true`, `false` or an empty value, see the migration guide


### Fixed

- Removed the `javascript` language from the CodeQL analysis workflow, as the repository contains no JS/TS source [(#60)](https://github.com/wultra/powerauth-nextstep/issues/60)


## [2.2.2] - 2026-08-27

### Added

- Added `specialChars` configuration parameter to `CredentialGenerationParam` to allow customizing the set of special characters used during password generation [(#68)](https://github.com/wultra/powerauth-nextstep/issues/68)


## [2.2.1] - 2026-08-12

### Fixed

- Updated `wultra-core` to 2.2.1 to fix date serialization compatibility with Jackson 3 [(#54)](https://github.com/wultra/powerauth-nextstep/issues/54)


## [2.2.0] - 2026-07-23

### Changed

- Upgraded Docker base image to `ibm-semeru-runtimes:open-jdk-25.0.3.0-jre-noble` (OpenJDK 25) [(#46)](https://github.com/wultra/powerauth-nextstep/issues/46)
- Migrated to Spring Boot 4 and Jackson 3 [(#37)](https://github.com/wultra/powerauth-nextstep/issues/37)

[unreleased]: https://github.com/wultra/powerauth-nextstep/compare/2.3.0...HEAD
[2.3.0]: https://github.com/wultra/powerauth-nextstep/compare/2.2.2...2.3.0
[2.2.2]: https://github.com/wultra/powerauth-nextstep/compare/2.2.1...2.2.2
[2.2.1]: https://github.com/wultra/powerauth-nextstep/compare/2.2.0...2.2.1
[2.2.0]: https://github.com/wultra/powerauth-nextstep/compare/2.0.0...2.2.0
