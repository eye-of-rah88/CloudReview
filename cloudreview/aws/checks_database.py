# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Database checks (CIS AWS Foundations 2.2 and CIS AWS Database Services)."""

from __future__ import annotations

from ..engine import check
from .util import DATABASE, FAIL, FOUNDATIONS, PASS

RDS = ["rds:DescribeDBInstances"]


def _instances(ctx, region):
    return ctx.paginate("rds", "DescribeDBInstances", region, "DBInstances")


def _clusters(ctx, region):
    return ctx.paginate("rds", "DescribeDBClusters", region, "DBClusters")


def _per_instance(ctx, test, label_ok, label_bad):
    out = []
    for region in ctx.regions:
        for db in _instances(ctx, region):
            ok = test(db)
            out.append((PASS if ok else FAIL, region, db["DBInstanceArn"], label_ok if ok else label_bad))
    return out


@check(id="aws.rds.encrypted", cloud="aws", service="RDS",
       title="RDS database instances are encrypted at rest", severity="high",
       benchmarks=[(FOUNDATIONS, "2.2.1"), (DATABASE, None)], calls=RDS,
       remediation="Snapshot, copy the snapshot with encryption, restore, and cut over.")
def rds_encrypted(ctx):
    return _per_instance(ctx, lambda d: d.get("StorageEncrypted"), "Encrypted", "Not encrypted")


@check(id="aws.rds.minor_upgrades", cloud="aws", service="RDS",
       title="Automatic minor version upgrade is enabled for RDS instances", severity="low",
       benchmarks=[(FOUNDATIONS, "2.2.2"), (DATABASE, None)], calls=RDS,
       remediation="Modify the instance and enable auto minor version upgrade.")
def rds_minor(ctx):
    return _per_instance(ctx, lambda d: d.get("AutoMinorVersionUpgrade"), "Enabled", "Disabled")


@check(id="aws.rds.not_public", cloud="aws", service="RDS",
       title="RDS instances are not publicly accessible", severity="high",
       benchmarks=[(FOUNDATIONS, "2.2.3"), (DATABASE, None)], calls=RDS,
       remediation="Modify the instance and set Publicly accessible to No.")
def rds_public(ctx):
    return _per_instance(ctx, lambda d: not d.get("PubliclyAccessible"), "Not public", "Publicly accessible")


@check(id="aws.rds.multi_az", cloud="aws", service="RDS",
       title="RDS instances and clusters are deployed across multiple Availability Zones", severity="low",
       benchmarks=[(FOUNDATIONS, "2.2.4"), (DATABASE, None)], calls=RDS + ["rds:DescribeDBClusters"],
       remediation="Enable Multi-AZ on the instance or add a reader in another zone.")
def rds_multi_az(ctx):
    out = []
    for region in ctx.regions:
        in_cluster = set()
        for c in _clusters(ctx, region):
            ok = c.get("MultiAZ")
            in_cluster.update(m["DBInstanceIdentifier"] for m in c.get("DBClusterMembers", []))
            out.append((PASS if ok else FAIL, region, c["DBClusterArn"], "Multi-AZ" if ok else "Single AZ"))
        for d in _instances(ctx, region):
            if d["DBInstanceIdentifier"] in in_cluster:
                continue
            ok = d.get("MultiAZ")
            out.append((PASS if ok else FAIL, region, d["DBInstanceArn"], "Multi-AZ" if ok else "Single AZ"))
    return out


@check(id="aws.rds.backup_retention", cloud="aws", service="RDS",
       title="RDS automated backups are retained for at least 7 days", severity="medium",
       benchmarks=[(DATABASE, None)], calls=RDS,
       remediation="Set the backup retention period to 7 days or more.")
def rds_backup(ctx):
    return _per_instance(ctx, lambda d: d.get("BackupRetentionPeriod", 0) >= 7, "Retention 7+ days", "Retention under 7 days")


@check(id="aws.rds.deletion_protection", cloud="aws", service="RDS",
       title="Deletion protection is enabled on RDS instances", severity="low",
       benchmarks=[(DATABASE, None)], calls=RDS,
       remediation="Modify the instance and enable deletion protection.")
def rds_delete_protect(ctx):
    return _per_instance(ctx, lambda d: d.get("DeletionProtection"), "Enabled", "Disabled")


@check(id="aws.rds.iam_auth", cloud="aws", service="RDS",
       title="IAM database authentication is enabled where the engine supports it", severity="low",
       benchmarks=[(DATABASE, None)], calls=RDS,
       remediation="Enable IAM database authentication for MySQL, MariaDB and PostgreSQL instances.")
def rds_iam(ctx):
    out = []
    for region in ctx.regions:
        for d in _instances(ctx, region):
            if not any(e in d.get("Engine", "") for e in ("mysql", "mariadb", "postgres")):
                continue
            ok = d.get("IAMDatabaseAuthenticationEnabled")
            out.append((PASS if ok else FAIL, region, d["DBInstanceArn"], "Enabled" if ok else "Disabled"))
    return out


@check(id="aws.dynamodb.pitr", cloud="aws", service="DynamoDB",
       title="DynamoDB tables have point in time recovery enabled", severity="medium",
       benchmarks=[(DATABASE, None)], calls=["dynamodb:ListTables", "dynamodb:DescribeContinuousBackups"],
       remediation="Enable point in time recovery on each table.")
def ddb_pitr(ctx):
    out = []
    for region in ctx.regions:
        for t in ctx.paginate("dynamodb", "ListTables", region, "TableNames"):
            cb = ctx.call("dynamodb", "DescribeContinuousBackups", region, TableName=t)
            st = cb["ContinuousBackupsDescription"].get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus")
            out.append((PASS if st == "ENABLED" else FAIL, region, t, f"PITR {st}"))
    return out


@check(id="aws.elasticache.encryption", cloud="aws", service="ElastiCache",
       title="ElastiCache replication groups encrypt data in transit and at rest", severity="medium",
       benchmarks=[(DATABASE, None)], calls=["elasticache:DescribeReplicationGroups"],
       remediation="Create a new encrypted replication group and migrate, or enable in transit encryption where supported.")
def elasticache(ctx):
    out = []
    for region in ctx.regions:
        for g in ctx.paginate("elasticache", "DescribeReplicationGroups", region, "ReplicationGroups"):
            t, r = g.get("TransitEncryptionEnabled"), g.get("AtRestEncryptionEnabled")
            out.append((PASS if t and r else FAIL, region, g["ARN"], f"In transit {bool(t)}, at rest {bool(r)}"))
    return out


@check(id="aws.redshift.secure", cloud="aws", service="Redshift",
       title="Redshift clusters are encrypted and not publicly accessible", severity="high",
       benchmarks=[(DATABASE, None)], calls=["redshift:DescribeClusters"],
       remediation="Enable encryption and turn off public accessibility.")
def redshift(ctx):
    out = []
    for region in ctx.regions:
        for c in ctx.paginate("redshift", "DescribeClusters", region, "Clusters"):
            enc, pub = c.get("Encrypted"), c.get("PubliclyAccessible")
            out.append((PASS if enc and not pub else FAIL, region, c["ClusterIdentifier"],
                        f"Encrypted {bool(enc)}, public {bool(pub)}"))
    return out
