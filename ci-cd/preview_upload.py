"""CodeBuild preview and read-only local --check-existing ARN mode. Build a versioned Lambda ZIP and preview the existing Bath SAM stack."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile

ACCOUNT = "748752133403"
REGION = "eu-west-2"
STACK = "AI4NG-UploadLambda-prod"
BUCKET = "ai4ng-prod-sam-artifacts-" + ACCOUNT
# Reviewed SAM source. A deliberate infrastructure change requires a separate review.
TEMPLATE_SHA = "1d6792389202f702f7939951615e8ceddb4b2482"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def aws(service, operation, *args):
    cmd = ["aws", service, operation, *map(str, args), "--region", REGION, "--output", "json", "--no-cli-pager"]
    return json.loads(subprocess.check_output(cmd))


def package(work):
    tests = ET.parse(work / "tests/tests.trx")
    results = tests.findall(".//{*}UnitTestResult")
    passed = [r for r in results if "BathUploadTests.RejectsIncompleteUpload" in r.get("testName", "")
              and r.get("outcome") == "Passed"]
    require(len(passed) >= 3, "Expected all three upload validation cases to pass.")
    app = work / "app"
    for ext in ("dll", "deps.json", "runtimeconfig.json"):
        require((app / ("AI4NGUploadLambda." + ext)).is_file(), "Missing Lambda assembly or configuration.")
    runtime = json.loads((app / "AI4NGUploadLambda.runtimeconfig.json").read_text(encoding="utf-8-sig"))
    require(runtime["runtimeOptions"]["tfm"] == "net10.0", "Expected .NET 10.")
    dest = work / "upload.zip"
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for path in sorted(app.rglob("*")):
            require(not path.is_symlink(), "Unexpected symlink in published output.")
            if path.is_file():
                info = zipfile.ZipInfo(path.relative_to(app).as_posix())
                info.external_attr = (0o100755 if os.access(path, os.X_OK) else 0o100644) << 16
                z.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    return dest


def package_source(source):
    """Mirror SAM CLI packaging for this single hash-pinned, flat template only."""
    data = source.encode()
    require(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == TEMPLATE_SHA,
            "SAM source differs from the reviewed Bath version. Review the infrastructure separately.")
    # SAM CLI emits GetAtt as a pair and assigns SamResourceId even to non-functions.
    source, refs = re.subn(r"!GetAtt ([A-Za-z0-9]+)\.Arn$",
                           r'{"Fn::GetAtt": ["\1", "Arn"]}', source, flags=re.MULTILINE)
    source, resources = re.subn(r"^  ([A-Za-z0-9]+):\n(?=    Type: AWS::)",
                                r"  \1:\n    Metadata:\n      SamResourceId: \1\n",
                                source, flags=re.MULTILINE)
    require(refs == 5 and resources == 8, "Unexpected SAM template structure.")
    return source


def check_plan(changes):
    # An ARN reference can cause CloudFormation to re-evaluate IntegrationUri.
    # Require the precise dependency edge. Never allow a direct API edit.
    expected = {
        "AI4NGUploadLambda": ("AWS::Lambda::Function", "Code", "Static",
                               "DirectModification", None),
        "UploadIntegration": ("AWS::ApiGatewayV2::Integration", "IntegrationUri", "Dynamic",
                              "ResourceAttribute", "AI4NGUploadLambda.Arn"),
    }
    seen = set()
    for item in changes:
        rc = item["ResourceChange"]
        name = rc["LogicalResourceId"]
        details = rc.get("Details", [])
        print("Preview:", name, rc.get("Action"), rc.get("Replacement"), rc.get("Scope"),
              [(d.get("Target", {}).get("Name"), d.get("Evaluation"), d.get("ChangeSource"),
                d.get("CausingEntity"), d.get("Target", {}).get("RequiresRecreation"))
               for d in details], flush=True)
        require(name in expected and name not in seen, "Unexpected or duplicate resource: " + name)
        seen.add(name)
        require(rc.get("Action") == "Modify" and rc.get("Replacement") == "False"
                and rc.get("Scope") == ["Properties"] and len(details) == 1,
                "Unexpected scope, replacement or detail count for " + name)
        d = details[0]
        target = d.get("Target", {})
        actual = (rc.get("ResourceType"), target.get("Name"), d.get("Evaluation"),
                  d.get("ChangeSource"), d.get("CausingEntity"))
        require(target.get("Attribute") == "Properties" and target.get("RequiresRecreation") == "Never"
                and actual == expected[name], "Unexpected change or dependency for " + name)
    require("AI4NGUploadLambda" in seen, "Missing Upload Lambda code update.")


def check_existing(arn):
    prefix = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:changeSet/bath-upload-"
    require(arn.startswith(prefix), "Expected a Bath Upload preview ARN.")
    result = aws("cloudformation", "describe-change-set", "--stack-name", STACK,
                 "--change-set-name", arn, "--profile", "bath")
    require(result.get("StackName") == STACK and result.get("ChangeSetId") == arn
            and result.get("Status") == "CREATE_COMPLETE" and result.get("ExecutionStatus") == "AVAILABLE",
            "Expected an available preview for the Bath Upload stack.")
    check_plan(result["Changes"])
    print("Change shape accepted. Read-only check only. No change set executed.")


def main(work):
    rev = os.environ["AI4NG_SOURCE_SHA"]
    require(re.fullmatch(r"[0-9a-f]{40}", rev) and rev == os.environ["CODEBUILD_RESOLVED_SOURCE_VERSION"],
            "Commit mismatch.")
    require(os.environ["ARTIFACT_BUCKET"] == BUCKET and aws("sts", "get-caller-identity")["Account"] == ACCOUNT,
            "Expected the Bath account and SAM bucket.")
    stack = aws("cloudformation", "describe-stacks", "--stack-name", STACK)["Stacks"][0]
    require(stack["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE") and not stack.get("RoleARN")
            and {x["ParameterKey"]: x["ParameterValue"] for x in stack["Parameters"]} == {"Environment": "prod"},
            "Expected the existing stable prod stack without a separate CloudFormation role.")
    source = Path("infra/template.yaml").read_text(encoding="utf-8")
    source = package_source(source)
    old = "CodeUri: ../src/AI4NGUploadLambda/"
    require(source.count(old) == 1, "Unexpected SAM source layout.")
    archive = package(work)
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    key = f"{STACK}/ci/{rev}/{sha}.zip"
    put = aws("s3api", "put-object", "--bucket", BUCKET, "--key", key, "--body", archive,
              "--expected-bucket-owner", ACCOUNT, "--content-type", "application/zip")
    version = put.get("VersionId")
    require(version and version != "null", "Expected versioning in the SAM artifact bucket.")
    uri = json.dumps(dict(Bucket=BUCKET, Key=key, Version=version))
    template = work / "packaged.yaml"
    template.write_text(source.replace(old, "CodeUri: " + uri), encoding="utf-8")
    name = "bath-upload-" + rev[:12] + "-" + os.environ["CODEBUILD_BUILD_NUMBER"]
    print("Commit", rev, "ZIP SHA256", sha, "S3 version", version, flush=True)
    plan = aws("cloudformation", "create-change-set", "--stack-name", STACK, "--change-set-name", name,
               "--change-set-type", "UPDATE", "--template-body", "file://" + str(template),
               "--capabilities", "CAPABILITY_NAMED_IAM", "--parameters", "ParameterKey=Environment,UsePreviousValue=true",
               "--description", f"Review Upload {rev} SHA256 {sha}")["Id"]
    print("Unexecuted preview", plan, flush=True)
    for _ in range(60):
        response = aws("cloudformation", "describe-change-set", "--stack-name", STACK, "--change-set-name", plan)
        if response["Status"] == "CREATE_COMPLETE" and response["ExecutionStatus"] == "AVAILABLE":
            check_plan(response["Changes"])
            (work / "change.txt").write_text(plan, encoding="ascii")
            return
        if response["Status"] == "FAILED":
            raise SystemExit(response.get("StatusReason", "Failed to prepare change set."))
        time.sleep(4)
    raise SystemExit("Timed out waiting for a change set. No execution requested.")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--check-existing":
        check_existing(sys.argv[2])
    elif len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        main(Path(sys.argv[1]))
    else:
        sys.exit("Expected a CodeBuild work directory or --check-existing ARN.")
