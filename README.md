# slackgw

Send plain text to Slack from Kubernetes pods and GitHub Actions. One gateway
holds the bot token. A YAML grant binds one workload identity to one channel,
a service label and a send rate. All messages appear under the same bot.

## Run

Use Go 1.27 or build the Dockerfile. Install a Slack bot with
[`chat:write`](https://docs.slack.dev/reference/methods/chat.postMessage/)
and invite it to the destination channels. Inject its bot token through
`SLACK_BOT_TOKEN` from your secret manager. Keep it out of YAML and logs.

```sh
go test -race ./...
go build ./cmd/slackgw
./slackgw -check -config examples/config.yaml
cp examples/config.yaml config.yaml
# Edit the copy for your environment before starting.
./slackgw -config config.yaml -listen 127.0.0.1:8080
```

`-check` performs offline validation. The [example](examples/config.yaml)
contains both identity types. Remove Kubernetes grants when running outside
a cluster. GitHub-only mode needs no Kubernetes credentials. Restart after
changing grants or rotating the bot token.

The server speaks HTTP. Place it behind a TLS terminator and restrict direct
access. Limit incoming requests at the edge, including invalid credentials.
Disable logging of authorization headers and request bodies at proxies.
Use a distinct audience for each deployment. The health probe
`GET /healthz` returns 204 and does not check Slack.

## Send

```http
POST /v1/messages
Authorization: Bearer <workload JWT>
Content-Type: application/json

{"grant":"monitoring","text":"Backup completed"}
```

The text must be nonblank, with at most
3,000 Unicode code points and a total request size up to 256 KiB. The gateway
creates a Block Kit plain-text header and section. The notification fallback
contains only the trusted service label. The sender cannot supply a channel,
blocks, a display name or Slack formatting.

### Structured messages

Send optional plain-text fields, a context line and a table. The first
row contains headings. The first column wraps and the rest align right.

```json
{
  "grant": "monitoring",
  "text": "Weekly traffic",
  "fields": ["Requests\n12,840", "Sites\n8"],
  "context": "Last seven days",
  "replies": [
    {"text": "By site", "table": [["Site", "Requests"], ["example.org", "12,840"]]}
  ]
}
```

Each message allows up to ten fields of 2,000 characters each, one context
line of 2,000 characters and one rectangular table of 2–100 rows, 1–20
columns and 10,000 characters total (1,000 per cell). Send a list of up
to 15 replies with the same content schema. The gateway validates all pages
before posting. Threading requires explicit `allowReplies: true` and
`perMinute: 60` on the grant. Each reply consumes quota and is sent only
under the parent created by that request. The gateway paces delivery within
a 45-second deadline. Responses include `sent`, the number of acknowledged
messages. Do not replay a partially delivered batch automatically.
The GitHub Action accepts simple text. Use HTTP for structured requests.

| HTTP | Meaning |
| --- | --- |
| 200 | Slack accepted the message, e.g. `{"ok":true,"ts":"1.23"}` |
| 400 | Invalid payload or size |
| 401 | Missing or unverifiable credential |
| 403 | Unknown grant or identity mismatch |
| 429 | Local or Slack rate limit |
| 502 | Slack delivery failed or could not be confirmed |
| 503 | Kubernetes review unavailable |

Each grant has a per-process token bucket of size one. `perMinute: 10`
allows one send every six seconds. Replicas have independent limits and
multiple grants may share Slack's channel limit. Failed attempts consume
capacity. Delivery is synchronous with no queue, deduplication or automatic
retries. Retrying after an ambiguous failure may duplicate a message.

JSON audit records include the grant, authorized principal, status and Slack
timestamp. They omit credentials, message bodies and upstream error bodies.

## Kubernetes

Run the gateway with the [reviewer service account](examples/reviewer.yaml)
and its normal in-cluster API credentials. Only the gateway needs permission
to create TokenReviews. Configure Kubernetes audit policy to log TokenReview
at Metadata level or lower to avoid recording bearer tokens.

For a caller in namespace `monitoring`, use a dedicated service account.
Merge this fragment into the caller's Pod spec.

```yaml
serviceAccountName: reporter
automountServiceAccountToken: false
volumes:
  - name: notify
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: https://notify.example.org
            expirationSeconds: 600
containers:
  - name: reporter
    # Keep your application image and other settings here.
    volumeMounts:
      - name: notify
        mountPath: /var/run/notify
        readOnly: true
```

Read the projected token on each send so rotation takes effect. For example,
with curl 8.3 or later:

```sh
curl --fail-with-body --variable jwt@/var/run/notify/token \
  --expand-header 'Authorization: Bearer {{jwt:trim}}' \
  --json '{"grant":"monitoring","text":"Backup completed"}' \
  https://notify.example.org/v1/messages
```

The gateway checks TokenReview authentication, returned audience and exact
service account username. All pods using that account share its grants.
Restrict who can run pods as that account or request tokens for it.

## GitHub Actions

Set the exact repository, numeric repository ID, ref, workflow path and event
in the grant. For the sample, use a push to main in
`.github/workflows/release.yml`. A different reusable job workflow is denied.
Protect the trusted workflow and branch. Any step in an authorized job can
request its OIDC token. The gateway verifies GitHub's signature, issuer,
expiry and single audience before matching claims.

Use a trusted, fixed gateway URL. The Action requests an OIDC token with
the HTTPS origin as its audience. Do not derive the URL from event data.
The job needs a runner with Node 24 action support and HTTPS access to
the gateway. No checkout or stored bot credential is needed.

```yaml
permissions:
  id-token: write
steps:
  - uses: lesomnus/slackgw@v1
    id: notify
    with:
      url: https://notify.example.org
      grant: release
      text: Release published
```

The action returns the message timestamp as `steps.notify.outputs.ts`.
For immutable deployments pin the action to a reviewed commit.

## Directory policies

Instead of a static file, pass `-grants DIR -audience https://notify.example.org`.
Each `*.yaml` file directly in DIR contains a list like the entries under
`grants` in [the sample](examples/config.yaml). Names must be unique
across files. Use a file containing `[]` to revoke all grants explicitly.

Mount the entire ConfigMap directory without subPath. Every five seconds
the process reads a single projected generation. It swaps valid policies
atomically and keeps the last valid policy on read or validation errors.
Initial load errors stop startup. Updates take effect after the volume
refresh and the next poll. Unchanged grant rates preserve their buckets.
In directory mode, internal `GET /metrics` exposes `slackgw_policy_info`
with the active revision and `slackgw_policy_reload_success` (0 or 1).

### Offline policy tests

Most grants need no inline tests. Add a case when you can name the
mistake it should catch. Skip cases that simply copy the caller and
channel and change in step with the grant. Avoid inventing a different
branch or service account just to pair an allow case with a denial.

For example, the `monitoring` and `staging` namespaces each have a
`reporter` service account. Only the one in `monitoring` may post
production alerts. The case below catches a change to `staging` in
the grant's namespace.

Add `tests` to the grant in either policy format. Each case inherits the
grant name and supplies one complete caller identity and the expected
Slack channel ID or `deny`.

Add the Slack channel name as a comment next to its ID so reviewers can
see where messages go. The gateway uses only the ID for delivery.

```yaml
- name: monitoring
  display: Monitoring
  channel: C0123456789  # #production-alerts
  perMinute: 10
  kubernetes: {namespace: monitoring, serviceAccount: reporter}
  tests:
    - kubernetes: {namespace: staging, serviceAccount: reporter}
      want: deny
```

Run `slackgw -grants grants -audience https://notify.example.org -check`
or `slackgw -config config.yaml -check`. The CLI validates the policy and
checks the listed identities after authentication, entirely offline.
The server never runs the cases. Editing only tests leaves the active
revision and rate limits unchanged.

To keep a case after a grant is removed, put it in a separate YAML list
with an explicit `grant` and pass `-tests tests.yaml` to the CLI.

```yaml
- grant: retired
  kubernetes: {namespace: monitoring, serviceAccount: old-reporter}
  want: deny
```

`-tests` implies `-check` and includes inline cases. Passing a directory
(`-tests tests/`) retains the full coverage requirement for existing
suites. Every grant then needs an allowed and a denied case across the
inline and external tests.

## Container

The image supports Linux on amd64 and arm64. Mount a policy file at
`/config.yaml`. The process runs as UID 65532 and listens on port 8080.
Pass `SLACK_BOT_TOKEN` at runtime. To validate a local file without a token:

```sh
docker run --rm -v "$PWD/examples/config.yaml:/config.yaml:ro" \
  ghcr.io/lesomnus/slackgw:latest -check
```

The `latest` tag follows `main`. Each `main` commit is also tagged with its
full commit SHA, and each `v*` Git tag with its own name. Use the image digest
for reproducible deployments. The CI run summary lists it.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
