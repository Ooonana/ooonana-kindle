# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""GitHub-native admission and terminal scope checks. No network or keys here."""
import datetime
import hashlib
import re
import alpha002_boundary as b

OWNER=155229451
REPO=1473245948
WORKFLOW=".github/workflows/alpha002-guarded-preview.yml"
ENVIRONMENT="alpha002-owner-preview"
# Future build workflow is a distinct unimplemented source identity.
WORKFLOWS={"preview":WORKFLOW,"control":".github/workflows/alpha002-guarded-build.yml",
           "alpha-002":".github/workflows/alpha002-guarded-build.yml"}
ENVIRONMENTS={"preview":ENVIRONMENT,"control":"alpha002-owner-build","alpha-002":"alpha002-owner-build"}
JOB="Alpha 002 artwork review"
HEX40=re.compile("[0-9a-f]{40}")
HEX64=re.compile("[0-9a-f]{64}")

def ident(n):
    return type(n) is int and n>0

def epoch(s):
    b.need(type(s) is str and s.endswith("Z"),"GitHub UTC timestamp")
    return int(datetime.datetime.fromisoformat(s[:-1]+"+00:00").timestamp())

def run_scope(record,run,jobs,workflow,env,history,now,terminal=False):
    """Inputs from authenticated supervisor API only; pure predicate for tests."""
    keys={"schema","kind","stage","checkout","workflow_id","workflow_blob","run_id",
          "attempt","job_id","owner_id","repository_id","plan_sha256","environment_sha256",
          "runtime_manifest_sha256","supervisor_sha256","expires_unix","log_retention_until_unix",
          "public_log_review_sha256","prior_evidence_sha256","environment_id","retention_days"}
    # Schema 1 is retained for historical/synthetic validation only.
    # Schema 2 binds the future preview provider; neither shape authenticates
    # caller-supplied API data or supplies the missing trusted bootstrap.
    version = record.get("schema")
    if type(version) is int and version == 2:
        extra = {"recipe_sha256", "ancestor", "provider_evidence_sha256",
                 "bootstrap_sha256", "metadata_review_sha256", "limits_sha256", "job_seconds"}
        b.need(record.get("stage") == "preview" and set(record) == keys | extra and
               type(record["ancestor"]) is str and HEX40.fullmatch(record["ancestor"]) and
               record["ancestor"] != record["checkout"] and
               type(record["job_seconds"]) is int and 0 < record["job_seconds"] <= 300 and
               all(type(record[k]) is str and HEX64.fullmatch(record[k])
                   for k in extra-{"ancestor", "job_seconds"}), "versioned preview provider scope")
        keys |= extra
    b.need(set(record)==keys and type(version) is int and version in (1,2) and
           record["kind"]=="alpha002-github-admission" and record["stage"] in ("preview","control","alpha-002") and
           type(record["attempt"]) is int and record["attempt"]==1 and
           record["owner_id"]==OWNER and type(record["owner_id"]) is int and
           record["repository_id"]==REPO and type(record["repository_id"]) is int and
           all(ident(record[k]) for k in ("workflow_id","run_id","job_id","environment_id","expires_unix",
                                         "log_retention_until_unix","retention_days")) and
           all(type(record[k]) is str and HEX40.fullmatch(record[k]) for k in ("checkout","workflow_blob")) and
           all(type(record[k]) is str and HEX64.fullmatch(record[k]) for k in
               ("plan_sha256","environment_sha256","runtime_manifest_sha256","supervisor_sha256","public_log_review_sha256")) and
           (record["prior_evidence_sha256"] is None if record["stage"]=="preview" else
            type(record["prior_evidence_sha256"]) is str and HEX64.fullmatch(record["prior_evidence_sha256"])) and
           type(now) is int and now<record["expires_unix"]<=record["log_retention_until_unix"] and
           1<=record["retention_days"]<=90 and
           now+86400*record["retention_days"]<=record["log_retention_until_unix"],"exact run-specific record")
    b.need(run["id"]==record["run_id"] and type(run["id"]) is int and
           run["workflow_id"]==record["workflow_id"] and type(run["workflow_id"]) is int and
           type(run["run_attempt"]) is int and run["run_attempt"]==1 and
           run["head_sha"]==record["checkout"] and run["head_branch"]=="main" and
           run["path"].split("@")[0]==WORKFLOWS[record["stage"]] and run["event"]=="workflow_dispatch" and
           run["repository"]["id"]==run["head_repository"]["id"]==REPO and
           run["actor"]["id"]==run["triggering_actor"]["id"]==OWNER and
           (run["status"]=="completed" and run["conclusion"]=="success" if terminal else
            run["status"]=="in_progress" and run["conclusion"] is None),"actual run scope")
    b.need(workflow["id"]==record["workflow_id"] and workflow["path"]==WORKFLOWS[record["stage"]] and
           workflow["state"]=="active","reviewed workflow")
    b.need(type(jobs["total_count"]) is int and jobs["total_count"]==1 and len(jobs["jobs"])==1,"one job")
    job=jobs["jobs"][0]
    b.need(job["id"]==record["job_id"] and type(job["id"]) is int and job["run_id"]==run["id"] and
           type(job["run_attempt"]) is int and job["run_attempt"]==1 and job["head_sha"]==record["checkout"] and
           job["name"]=={"preview":JOB,"control":"Reference control","alpha-002":"Alpha 002 packaging"}[record["stage"]] and
           (job["status"]=="completed" and job["conclusion"]=="success" if terminal else
            job["status"]=="in_progress" and job["conclusion"] is None),"exact job")
    # No auto-created or bypassable environment. Missing API permissions/fields deny.
    b.need(env["id"]==record["environment_id"] and env["name"]==ENVIRONMENTS[record["stage"]] and
           env["can_admins_bypass"] is False and env["deployment_branch_policy"]==
           {"protected_branches":False,"custom_branch_policies":True},"protected environment")
    rules=env["protection_rules"]
    reviewers=[x for x in rules if x["type"]=="required_reviewers"]
    b.need(len(reviewers)==1 and reviewers[0]["prevent_self_review"] is False and
           len(reviewers[0]["reviewers"])==1 and reviewers[0]["reviewers"][0]["type"]=="User" and
           reviewers[0]["reviewers"][0]["reviewer"]["id"]==OWNER,"owner-required review")
    approved=[x for x in history if x["state"]=="approved" and x["user"]["id"]==OWNER and
              any(e["id"]==record["environment_id"] and e["name"]==ENVIRONMENTS[record["stage"]] for e in x["environments"])]
    b.need(len(history)==1 and len(approved)==1,"actual owner deployment approval")
    # History comment is exact record digest, not a broad yes/boolean.
    b.need(approved[0]["comment"]=="ALPHA002 "+b.sha(b.canonical_bytes(record)),"run-specific approval comment")
    b.need(epoch(run["run_started_at"])<=now and epoch(job["started_at"])<=now,"actual execution time")
    if terminal:
        b.need(epoch(job["completed_at"])<=record["expires_unix"] and
               epoch(run["updated_at"])<=record["log_retention_until_unix"],"terminal admission expiry")
    return job

def marker_record(record,observed):
    return {"record_sha256":b.sha(b.canonical_bytes(record)),
            "api_sha256":b.sha(b.canonical_bytes(observed)),
            "run_id":record["run_id"],"job_id":record["job_id"],"attempt":1}

def terminal_scope(record,observed,run,jobs,log_marker,terminal_time,stage,checkout,plan,environment):
    # The legacy terminal format cannot authorize the new provider lane.
    b.need(record.get("schema")==1, "HOLD: versioned provider terminal not integrated")
    b.need(record["stage"]==stage and record["checkout"]==checkout and
           record["plan_sha256"]==plan and record["environment_sha256"]==environment and
           record["run_id"]==run["id"] and record["job_id"]==jobs["jobs"][0]["id"],"prior admission binding")
    b.need(set(observed)=={"run","jobs","workflow","environment","history","branches","admitted_at"} and
           type(observed["admitted_at"]) is int,"prior observed API scope")
    run_scope(record,observed["run"],observed["jobs"],observed["workflow"],observed["environment"],
              observed["history"],observed["admitted_at"])
    b.need(run["status"]=="completed" and run["conclusion"]=="success" and
           run["head_sha"]==checkout and type(run["run_attempt"]) is int and run["run_attempt"]==1 and
           run["workflow_id"]==record["workflow_id"] and run["event"]=="workflow_dispatch" and
           run["path"].split("@")[0]==WORKFLOWS[stage] and run["head_branch"]=="main" and
           run["repository"]["id"]==run["head_repository"]["id"]==REPO and
           run["actor"]["id"]==run["triggering_actor"]["id"]==OWNER and
           type(jobs["total_count"]) is int and jobs["total_count"]==1 and len(jobs["jobs"])==1 and
           jobs["jobs"][0]["run_id"]==run["id"] and jobs["jobs"][0]["head_sha"]==checkout and
           type(jobs["jobs"][0]["run_attempt"]) is int and jobs["jobs"][0]["run_attempt"]==1 and
           jobs["jobs"][0]["name"]==observed["jobs"]["jobs"][0]["name"] and
           jobs["jobs"][0]["status"]=="completed" and jobs["jobs"][0]["conclusion"]=="success",
           "prior exact terminal job")
    b.need(observed["branches"]==["main"] and b.same(log_marker,marker_record(record,observed)) and
           type(terminal_time) is int and observed["admitted_at"]<=terminal_time<=record["expires_unix"] and
           terminal_time<=epoch(jobs["jobs"][0]["completed_at"])<=record["expires_unix"] and
           epoch(run["updated_at"])<=record["log_retention_until_unix"],"prior admission/terminal binding")
    return record
