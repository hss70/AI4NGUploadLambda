"""Run in the AI4NGUploadLambda repository. Default mode is read-only.
--target prints the verified Git remote name without contacting GitHub or AWS.
--stage adds just the Bath files to the Git index after the checks.
--preview-pipeline creates an unexecuted CI stack change set after the Git push.
No mode commits, pushes, executes changes, starts training or edits the upload stack.
"""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ACCOUNT, REGION = "748752133403", "eu-west-2"
CI = "AI4NG-UploadCI-prod"
UPLOAD = "AI4NG-UploadLambda-prod"
FILES = {
    "infra/template.yaml": "1d6792389202f702f7939951615e8ceddb4b2482",
    "src/AI4NGUploadLambda/AI4NGUploadLambda.csproj": "d55a52fa791246c913228340d131dbfc9cfe16cd",
    "src/AI4NGUploadLambda/aws-lambda-tools-defaults.json": "57ddb7196985103746e7101fda92b2a0d1911ad0",
    "test/AI4NGUploadLambda.Tests/AI4NGUploadLambda.Tests.csproj": "a2fc0a248e0157664befe3bdf82333d720a0e18c",
}
ADDED = ["ci-cd/upload-bath.yaml", "ci-cd/buildspec-upload-bath.yml", "ci-cd/preview_upload.py",
         "ci-cd/bath_upload.py", "ci-cd/README-bath-upload.md", "test/AI4NGUploadLambda.Tests/BathUploadTests.cs"]
PATHS = list(FILES) + ADDED


class Stop(Exception):
    pass


def check(ok, message):
    if not ok:
        raise Stop(message)


def run(*cmd):
    p = subprocess.run(cmd, capture_output=True, timeout=300)
    if p.returncode:
        err = p.stderr.decode("utf-8", "replace")
        error = re.search(r"An error occurred \(([\w.:-]+)\)", err)
        why = error.group(1) if error else "check CLI output or credentials"
        if "sso" in err.lower():
            why += " / try aws sso login --profile bath"
        raise Stop(" ".join(cmd[:3]) + " failed: " + why)
    return p.stdout.decode("utf-8").strip()


def git(*args):
    return run("git", *args)


def aws(*args):
    return json.loads(run("aws", *args, "--region", REGION, "--profile", "bath",
                          "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"))


UPLOAD_URL = re.compile(
    r"(?:https://(?:[A-Za-z0-9-]+@)?github\.com(?::443)?/|git@github\.com:|"
    r"ssh://git@github\.com(?::22)?/|ssh://git@ssh\.github\.com:443/)"
    r"hss70/AI4NGUploadLambda(?:\.git)?/?", re.I | re.ASCII
)
NO_TARGET = ("No verified hss70/AI4NGUploadLambda remote. Check the publishing "
             "instructions in ci-cd/README-bath-upload.md before pushing.")


def upload_remote():
    """Only accept a single matching fetch and push URL. Never print the URLs."""
    names = git("remote").splitlines()
    for name in sorted(names, key=lambda n: n != "origin"):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name):
            continue
        try:
            fetch = git("remote", "get-url", "--all", name)
            push = git("remote", "get-url", "--push", "--all", name)
        except Stop:
            continue
        if UPLOAD_URL.fullmatch(fetch) and UPLOAD_URL.fullmatch(push):
            return name
    return None


def check_branch():
    check(not git("rev-parse", "--show-prefix"), "Run from the Upload repository root.")
    check(git("branch", "--show-current") == "uni-prod",
          "Use your existing local Upload uni-prod branch. Do not base the new CI on main.")


ORIGINAL_PROJECTS = {
    "src/AI4NGUploadLambda/AI4NGUploadLambda.csproj": "7890006576271b0bd665de064858d7efbff5a55c",
    "test/AI4NGUploadLambda.Tests/AI4NGUploadLambda.Tests.csproj": "4de8356a5c4f74c49899604ce1ce9f6377e4ef07",
}


def blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def matches_baseline(path, expected):
    if git("hash-object", "--path=" + path, "--", path) == expected:
        return True
    if path not in ORIGINAL_PROJECTS and not path.endswith("aws-lambda-tools-defaults.json"):
        return False
    data = Path(path).read_bytes().replace(b"\r\n", b"\n")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    data = data.rstrip(b"\n")
    normalized = (blob_id(data), blob_id(data + b"\n"))
    # Same net10.0 application project with only AWSSDK.S3 updated.
    if (path == "src/AI4NGUploadLambda/AI4NGUploadLambda.csproj"
            and "5c1de31dd70a1c47a693b434e109e189af688e5a" in normalized):
        print("Accepted Upload project variant with AWSSDK.S3 4.1.100.1.")
        return True
    if expected in normalized:
        print("Only UTF-8 BOM or line endings differ:", path)
        return True
    if path in ORIGINAL_PROJECTS:
        # Reconstruct the expected .NET 10 project from the original Git blob.
        src = subprocess.run(["git", "cat-file", "blob", ORIGINAL_PROJECTS[path]],
                             capture_output=True, timeout=10)
        baseline = src.stdout.replace(b">net8.0<", b">net10.0<")
        if not src.returncode and blob_id(baseline) == expected:
            for line in difflib.unified_diff(baseline.decode().splitlines(),
                    data.decode("utf-8", "replace").splitlines(),
                    "Bath reference/" + path, "Local/" + path, n=1, lineterm=""):
                print(line)
        else:
            print("Original Git blob unavailable. Compare with git diff HEAD --", path)
    return False


def local(strict=True):
    check_branch()
    different = []
    handler = "src/AI4NGUploadLambda/Function.cs"
    expected = {**FILES, handler: "d39f918bbbde213787d351454c7c2eff98a89722"}
    for path in PATHS + [handler]:
        check(Path(path).is_file() and not Path(path).is_symlink(), "Missing or invalid file " + path)
        if path in expected and not matches_baseline(path, expected[path]):
            different.append(path)
    if different:
        print("Review differences from the Bath reference:", *different, sep="\n  ")
        check(not strict, "Resolve or review the baseline differences before staging or previewing.")
        print("Read-only inspection only. Staging and pipeline preview remain blocked.")
    else:
        print("Upload uni-prod file checks passed.")


def inspect_bath():
    check(aws("sts", "get-caller-identity")["Account"] == ACCOUNT, "Wrong AWS account.")
    pipeline = aws("codepipeline", "get-pipeline", "--name", "AI4NG-T1Docker-prod")["pipeline"]
    arn = pipeline["stages"][0]["actions"][0]["configuration"]["ConnectionArn"]
    check(re.fullmatch(f"arn:aws:codeconnections:{REGION}:{ACCOUNT}:connection/[a-zA-Z0-9-]+", arn),
          "Unexpected connection account or region.")
    conn = aws("codeconnections", "get-connection", "--connection-arn", arn)["Connection"]
    check(conn["ConnectionStatus"] == "AVAILABLE" and conn["ProviderType"] == "GitHub",
          "Check the classifier pipeline GitHub connection.")
    print("Using classifier pipeline connection:", conn["ConnectionName"])
    app = aws("cloudformation", "describe-stacks", "--stack-name", UPLOAD)["Stacks"][0]
    check(app["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE") and not app.get("RoleARN"),
          "Check Upload stack status and any attached CloudFormation role.")
    check({i["ParameterKey"]: i["ParameterValue"] for i in app["Parameters"]} == {"Environment": "prod"},
          "Unexpected deployed Upload parameters.")
    check(any(i.get("OutputKey") == "UploadLambdaName" and i.get("OutputValue") == "ai4ng-prod-upload"
              for i in app["Outputs"]), "Unexpected Upload function name.")
    exports = {x["Name"]: x["Value"] for x in aws("cloudformation", "list-exports")["Exports"]}
    bucket = "ai4ng-prod-sam-artifacts-" + ACCOUNT
    check(exports.get("AI4NG-prod-SamArtifactBucketName") == bucket and
          exports.get("AI4NG-prod-SamArtifactBucketArn") == "arn:aws:s3:::" + bucket,
          "Check Bath SAM bucket exports.")
    common = ["SharedHttpApiId", "ParticipantAuthorizerId"]
    for service, imports in {
        "Upload": ["SamArtifactBucketName", "SamArtifactBucketArn"],
        "Classifier": [s + x for s in ("EEGClassifierTable", "EEGResultsBucket", "ProcessingStatusTable",
                       "FBCSPSessionFilesTable") for x in ("Name", "Arn")],
        "Status": ["ProcessingStatusTableArn", "ProcessingStatusTableName", "ClassifierLogGroupName"],
        "Notifications": ["ClassifierReadyTopicArn"],
    }.items():
        missing = [x for x in common + imports if "AI4NG-prod-" + x not in exports]
        print(service, "missing exports: " + ", ".join(missing) if missing else "key shared exports present")
        if service == "Upload":
            check(not missing and all("NetworkStack-" + x in exports for x in ("PrivateSG", "PrivateSubnetIds")),
                  "Missing Upload dependencies.")
    print("Export checks cover dependencies only. Runtime permissions and user isolation need separate tests.")
    return arn


def stage():
    check(not git("ls-files", "--unmerged"), "Unmerged files present.")
    check(not git("diff", "--cached", "--name-only"), "Index already has changes. Review before staging.")
    git("add", "--", *PATHS)
    print(git("diff", "--cached", "--name-status"))
    check(set(git("diff", "--cached", "--name-only").splitlines()) <= set(PATHS),
          "Unexpected staged files. Inspect the index.")
    print("Review the staged files and the rest of the tracked snapshot before committing.")


def preview(arn):
    head = git("rev-parse", "HEAD")
    check(not git("status", "--porcelain", "--untracked-files=no"), "Commit the reviewed files before previewing.")
    git("ls-files", "--error-unmatch", "--", *PATHS)
    ref = "refs/heads/uni-prod"
    remote = upload_remote()
    check(remote, NO_TARGET)
    check(git("ls-remote", "--heads", remote, ref) == head + "\t" + ref,
          "The uni-prod branch on hss70/AI4NGUploadLambda must exist and match HEAD.")
    print("Reviewing the pipeline stack for", head, flush=True)
    cmd = ["aws", "cloudformation", "deploy", "--template-file", "ci-cd/upload-bath.yaml",
           "--stack-name", CI, "--parameter-overrides", "ConnectionArn=" + arn, "DetectChanges=false",
           "--capabilities", "CAPABILITY_NAMED_IAM", "--tags", "Project=AI4NG", "Environment=prod",
           "--region", REGION, "--profile", "bath", "--no-execute-changeset", "--no-cli-pager"]
    subprocess.run(cmd, check=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = cli.add_mutually_exclusive_group()
    modes.add_argument("--target", action="store_true")
    modes.add_argument("--stage", action="store_true")
    modes.add_argument("--preview-pipeline", action="store_true")
    args = cli.parse_args()
    if args.target:
        check_branch()
        remote = upload_remote()
        check(remote, NO_TARGET)
        print(remote)
        return
    local(strict=args.stage or args.preview_pipeline)
    arn = inspect_bath()
    if args.stage:
        stage()
    elif args.preview_pipeline:
        preview(arn)
    else:
        remote = upload_remote()
        print("Verified Upload remote: " + remote if remote else "Publishing pending. " + NO_TARGET)
        print("Read-only check complete. No changes made.")


if __name__ == "__main__":
    try:
        main()
    except (Stop, OSError, KeyError, ValueError, IndexError, subprocess.SubprocessError) as exc:
        sys.exit("STOP: " + str(exc))
