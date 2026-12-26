# Security policy

## Supported versions

Only the latest version on the `main` branch gets security fixes.

## Reporting a vulnerability

Please do not post details of a vulnerability publicly. Open an issue that only says you found a security problem and would like a private contact, and you will get a reply there with how to send the details.

Include the tool, the command you ran and what happened. Never include a real access token, and revoke any token you think was exposed.

## Tokens

The tools read `GITHUB_TOKEN` from the environment and send it only to `https://api.github.com`. They never write it to a file or print it. They only read from GitHub, so a read-only token is enough.
