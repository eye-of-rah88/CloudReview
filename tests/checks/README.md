# Per check tests

This folder tests each check on its own, through the same engine and read only guards as a real assessment. Nothing reaches a real cloud. AWS runs against moto. Azure and Entra ID run against recorded responses.

## What every check gets automatically

`test_sweeps.py` runs every registered check, built in or from a pack, with no setup:

| Sweep | What it proves |
| --- | --- |
| Access denied | With every call refused, the check reports neither PASS nor FAIL, and each error carries a hint naming what to fix. |
| Read only | Against a small populated scope, the check sends only calls it declared, and only reads (Get, List or Describe for AWS, GET to Azure Resource Manager or Microsoft Graph v1.0 for Azure and Entra ID). |

A new check is covered by both sweeps as soon as it is registered.

`test_harness.py` registers deliberately broken checks and shows the harness refuses each one: an undeclared call, a declared write call, a raw client call outside the allowlist, and a request to another host.

## Adding pass and fail cases

Every check that has cases must have at least one pass case and one fail case. Add an `error` case when the check handles a failure itself, for example by reporting MANUAL.

### AWS (`aws_cases.py`)

Seed moto with boto3 calls, then state what the check should report.

```python
@case("aws.s3.versioning", "pass", PASS)
def _(h):
    s3 = h.client("s3")
    s3.create_bucket(Bucket="kept", CreateBucketConfiguration=LOC)
    s3.put_bucket_versioning(Bucket="kept", VersioningConfiguration={"Status": "Enabled"})
```

The expectation is a status that every finding must have, or a dict of resource to status. Use a dict when moto's defaults, such as the default VPC, add findings the case is not about. A key may be part of the resource, such as a bucket or user name. If the resource ID is only known after seeding, return the dict from the seed function.

### Azure and Entra ID (`recorded/azure/*.json`, `recorded/entra/*.json`)

One file per check. Responses are keyed by the endpoint key the check declares (see `ENDPOINTS` in `cloudreview/azure/client.py`, or `rule:<id>` for a pack rule).

```json
{
  "check": "azure.storage.blob_soft_delete",
  "shared": {"storage_accounts": [{"id": "/subscriptions/.../storageAccounts/sa1", "name": "sa1", "properties": {}}]},
  "cases": [
    {"kind": "pass", "responses": {"blob_service": {"properties": {"deleteRetentionPolicy": {"enabled": true, "days": 14}}}}},
    {"kind": "fail", "responses": {"blob_service": {"properties": {"deleteRetentionPolicy": {"enabled": false}}}}}
  ]
}
```

* A list becomes a page of results (`{"value": [...]}`). An object is returned as it is.
* `"blob_service@sa1"` answers only for the parent resource named `sa1`.
* `{"__status__": 403, "code": "AuthorizationFailed"}` fails the call as Azure would. 404 means not found.
* `expect` defaults to PASS for a pass case and FAIL for a fail case. It can also be a dict of resource to status.

Shape responses on the real API. Never paste output from a client environment: names, IDs and tenant details must be invented.

## Running

```
python -m pytest -q tests/checks
python -m tests.checks.coverage            # how many checks have pass and fail cases
python -m tests.checks.coverage --missing  # which checks still need them
```

`MOTO_GAPS` in `test_sweeps.py` lists AWS checks whose APIs moto does not implement yet. They still get the access denied sweep, and a test fails once moto supports them so they can be moved back.
