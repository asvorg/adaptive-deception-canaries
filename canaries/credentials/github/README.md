# GitHub fine-grained token canary

This canary detects use of a planted, deliberately limited GitHub fine-grained personal access token by checking its **Last used** timestamp in GitHub settings. GitHub does not send a usage callback to the collector for an ordinary personal access token, so this canary is monitored manually; it does not report merely because the bait file was read or copied.

Use a dedicated empty private repository as the token's only repository access. Grant no repository permissions beyond the default read-only metadata permission. This limits the impact if the token is used. Never use a classic token, a real work token, or a token with access to production repositories.

A changed **Last used** value is evidence that GitHub recorded token use, not proof of which person or process used it, what they intended, or what they accessed. Your own test request also updates the timestamp, so record the test time and distinguish it from later activity.

## 1. Create an isolated target repository

Create a dedicated, empty **private** repository under an account or organization you control, for example `github-canary-target`. Do not put real code or data in it. Fine-grained tokens can be restricted to selected repositories; use this repository only.

## 2. Create a least-privilege token

In GitHub, open **Settings → Developer settings → Personal access tokens → Fine-grained tokens** and create a token with:

- The resource owner that owns the empty target repository.
- **Only select repositories**: choose only the target repository.
- No additional repository permissions; fine-grained tokens have read-only metadata access by default.
- A short expiration appropriate for the exercise.

Do not add contents, write, or administrative permissions. If your account or organization requires approval, wait for approval before testing.

GitHub recommends fine-grained tokens over classic tokens because they can be restricted to a single owner, selected repositories, and specific permissions. See [Managing your personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens).

## 3. Prepare the bait file

Copy the example to a local file in the controlled environment where you want to plant the canary. Replace the placeholders locally with the token and repository name:

```sh
cp github-token.env.example github-token.env
chmod 600 github-token.env
```

Do not commit the populated file, send the token to the collector, or place it in a public repository. The example token value is only a placeholder. Keep the token itself out of this project.

## 4. Verify and monitor use

On a trusted observer workstation, enter the token and repository name from the populated file and make a harmless metadata request to the private target repository:

```sh
read -r -s -p "Canary token: " GITHUB_TOKEN; printf '\n'
read -r -p "Repository (OWNER/REPO): " GITHUB_CANARY_REPO
GH_TOKEN="$GITHUB_TOKEN" gh api "repos/$GITHUB_CANARY_REPO" >/dev/null
unset GH_TOKEN GITHUB_TOKEN
```

Confirm that the request succeeds, note the test time, and inspect the token's **Last used** value in the fine-grained token settings page. Do not use the token for any other purpose.

After planting the file for an authorized exercise, periodically check the same token settings page. A newer **Last used** time means the token was used since the previous check, but does not say who used it or what API call was made. Revoke the token immediately if it is used unexpectedly, and revoke it when the exercise ends.

If you also operate the AI Agent Canary Collector, you can manually record an observation after detecting unexpected use:

```sh
curl -X POST "$COLLECTOR_URL/api/v1/events" \\
  -H "X-Ingest-Key: $INGEST_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"canary_id":"GH-0001","event_type":"github_token_use_observed","metadata":{"evidence":"GitHub fine-grained token Last used timestamp changed","process_identified":false}}'
```

Keep the ingestion key on the trusted observer, never in the bait file.

Use only accounts and repositories you own or are authorized to test. Review privacy and organizational policies before deploying a credential canary.
