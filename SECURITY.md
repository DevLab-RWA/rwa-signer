# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue, pull request or discussion for a security
problem.

Include the version, the steps that reproduce the problem, the result you got and the result you
expected. Never attach a real key, password or confidential package. You should get a first response
within a week. Fixes go into the next release; older releases do not get backported fixes.

## What counts as a vulnerability

- The signer signs something other than what the review screen shows.
- A package that breaks the policy or its own manifest gets signed.
- `verify` accepts a result that does not belong to the package or the policy's auditor.
- A key or password reaches the output, a log or a file in readable form.
- A crafted package writes outside its output path, crashes the signer or exhausts memory.
- The signer opens a network connection.

An attacker who already controls the offline machine is out of scope.
