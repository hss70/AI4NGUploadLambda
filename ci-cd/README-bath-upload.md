# Bath Upload pipeline

This is a separate CI stack for the existing AI4NG-UploadLambda-prod SAM application. Its GitHub source is hss70/AI4NGUploadLambda on uni-prod. The helper reads the connection ARN from the working Bath classifier pipeline. No GitHub AWS keys are needed.

The default check reads local Git and AWS. It checks the original Bath Upload files from the first deployment and reports key exports for the next services. These checks intentionally refer to that first baseline. Review and update the checks if the handler or infrastructure evolves.

## First installation

Run these from the Upload repository root in PowerShell after applying the patch on the existing Bath branch. Use the Bath-specific buildspec in this directory. Leave the dev buildspec and samconfig.toml alone.

```powershell
python ci-cd/bath_upload.py
dotnet test test/AI4NGUploadLambda.Tests/AI4NGUploadLambda.Tests.csproj -c Release -p:PublishReadyToRun=false
```

After successful checks, inspect the staged paths and the tracked snapshot. CodeConnections delivers the entire tracked snapshot to the Bath SAM bucket. Keep credentials, session recordings and unrelated files out of it. The stage command includes the four Bath application changes if they are still uncommitted. It leaves other paths alone. If the index already contains work, inspect it first.

```powershell
python ci-cd/bath_upload.py --stage
git diff --cached --name-status
git ls-files
```

## Publishing

The default check and staging work without a matching remote. Before publishing, the helper checks the configured fetch and push URLs locally and prints only the name of a matching remote. It prefers `origin` when several match. This check does not confirm GitHub access.

If no remote matches, check that this is the AI4NG Upload checkout. To keep all existing remotes, you can add a separate one if the name is unused. Run this only if needed.

```powershell
git remote add bath-upload https://github.com/hss70/AI4NGUploadLambda.git
```

After review, commit and publish only to the AI4NG repository. Stop on any command error.

```powershell
$uploadRemote = python ci-cd/bath_upload.py --target
if ($LASTEXITCODE -ne 0 -or -not $uploadRemote) { throw "Check the Upload remote." }
git commit -m "Add Bath Upload CI and prepare reviewed SAM updates"
if ($LASTEXITCODE -ne 0) { throw "Check the commit before pushing." }
git push $uploadRemote HEAD:refs/heads/uni-prod
if ($LASTEXITCODE -ne 0) { throw "Check the push before previewing." }
python ci-cd/bath_upload.py --preview-pipeline
```

This prepares an unexecuted change set for AI4NG-UploadCI-prod. Inspect its exact ARN. On first creation expect only BuildLogs, BuildRole, BuildProject, PipelineRole and UploadPipeline to be added.

```powershell
$bath = @('--profile','bath','--region','eu-west-2','--no-cli-pager')
$plan = Read-Host 'CI stack change set ARN printed by the preview'
aws cloudformation describe-change-set @bath --stack-name AI4NG-UploadCI-prod --change-set-name $plan --query "{State:ExecutionStatus,Parameters:Parameters,Changes:Changes[].ResourceChange.{Action:Action,Id:LogicalResourceId,Type:ResourceType}}" --output json
```

Creating the pipeline starts the first build and incurs AWS charges. After reviewing that infrastructure change set, create the pipeline once.

```powershell
aws cloudformation execute-change-set @bath --stack-name AI4NG-UploadCI-prod --change-set-name $plan
aws cloudformation wait stack-create-complete @bath --stack-name AI4NG-UploadCI-prod
aws codepipeline get-pipeline-state @bath --name AI4NG-UploadCI-prod --query "stageStates[].{Stage:stageName,State:latestExecution.status,Error:actionStates[0].latestExecution.errorDetails.message}" --output table
```

## Release review

The pipeline tests missing upload inputs and missing identity, publishes the .NET 10 Linux x64 application, versions a ZIP in the SAM bucket and prepares an UPDATE change set for the existing Upload stack. The ZIP uses framework-dependent IL. The SAM template supplies the .NET 10 runtime. No Docker privileges, EEG bucket permissions, Lambda update permissions, role passing or change set execution are granted to the build. The existing bucket and API are shared with live services.

The pipeline rejects unexpected resource modifications and replacements. Review any failed preview without executing it. A failed build may leave a ZIP and an unexecuted change set. If AWS rejects an operation, record the exact role, action and resource. Check its permissions boundary before requesting a narrowly scoped change.

After a successful build, the CodeBuild log and exported variable UPLOAD_CHANGE_SET give the exact **application** change set ARN. Keep the first one unexecuted during the running MI test. Automatic push detection defaults to false. Use Release change for later builds. An application preview is independent of the earlier CI stack preview.

```powershell
$bath = @('--profile','bath','--region','eu-west-2','--no-cli-pager')
$appPlan = Read-Host 'Upload application change set ARN from the successful build'
aws cloudformation describe-change-set @bath --stack-name AI4NG-UploadLambda-prod --change-set-name $appPlan --query "{State:ExecutionStatus,CommitAndHash:Description,Changes:Changes[].ResourceChange.{Action:Action,Id:LogicalResourceId,Replace:Replacement,Targets:Details[].Target}}" --output json
```

For an intentional application release, verify the exact commit, build outcome, ZIP digest and template. Expect only AI4NGUploadLambda Code to change in place. Execute that reviewed change set in CloudFormation with Bath SSO. Verify the upload route rejects missing credentials and that a synthetic participant can get a presigned URL. Do not share tokens or signed URLs. Leave automatic EEG processing disabled until routing and the training workflow have been validated.
