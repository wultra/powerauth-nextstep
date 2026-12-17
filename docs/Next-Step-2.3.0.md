# Migration from 2.2.0 to 2.3.0

This guide contains instructions for migration from PowerAuth Next Step version `2.2.x` to version `2.3.0`.

## Database Changes

For convenience, you can use liquibase for your database migration.

The main Liquibase script is located in path [db/changelog/db.changelog-master.xml](db/changelog/db.changelog-master.xml).

### `ns_user_contact` and `ns_otp_storage` Tables

A new Liquibase changeset adds three columns to support contact verification. The `verification_method` and `timestamp_verified` columns are nullable with no default value, so existing contacts remain unverified (`null`). The `otp_purpose` column defaults to `GENERIC`, and existing OTPs bound to an operation (`operation_id` is not null) are set to `OPERATION`.

- `ns_user_contact.verification_method` (`varchar(32)`) – verification method that confirmed the contact.
- `ns_user_contact.timestamp_verified` (`timestamp`) – time at which the contact was verified.
- `ns_otp_storage.otp_purpose` (`varchar(32)`, not null, default `GENERIC`) – purpose the OTP was issued for (`GENERIC`, `OPERATION` or `CONTACT_VERIFICATION`).

For manual changes use SQL scripts:

- [PostgreSQL script](sql/postgresql/migration_2.2.0_2.3.0.sql)
- [Oracle script](./sql/oracle/migration_2.2.0_2.3.0.sql)

## Dependency Updates

### Docker Base Image

The Docker images are based on the updated Wultra base images `jre-semeru-25-liquibase-4_10` and `jre-semeru-25_9` with glibc security fixes. The new base image sets the JVM DNS cache TTL (`networkaddress.cache.ttl`) to 30 seconds, so DNS changes are picked up within 30 seconds. No action is required.

### JDBC Drivers

The Docker images bundle updated JDBC drivers:

| Database | Driver | Version |
|---|---|---|
| PostgreSQL | `org.postgresql:postgresql` | 42.7.15 |
| Microsoft SQL Server | `com.microsoft.sqlserver:mssql-jdbc` | 13.6.3 |
| Oracle | `com.oracle.database.jdbc:ojdbc11` | 23.26.4 |

#### PostgreSQL: `ssl` Connection Property

<!-- begin box warning -->
**Breaking change:** when the JDBC URL does not set `sslmode`, the `ssl` property now accepts only `true`, `false` or an empty value (case-insensitive). Any other value, for example `ssl=1`, `ssl=on`, `ssl=require` or `ssl=verify-full`, makes the connection fail with `Invalid ssl value` (SQLState `08001`). Previously, such values were silently treated as `sslmode=prefer`.
<!-- end -->

If your datasource URL sets `ssl` to any other value, replace it with `sslmode`:

```
jdbc:postgresql://host:5432/db?sslmode=require
```

URLs that already use `sslmode` are not affected.

#### Microsoft SQL Server: `prepareMethod=none`

This applies only if your JDBC URL sets `prepareMethod=none`; the default `prepexec` is not affected. With `prepareMethod=none`, `executeBatch()` now returns the real update counts instead of `1` for every successful entry, failures are reported as `BatchUpdateException` and batch entries returning a result set are rejected. Verify your batch operations if you use this setting.
