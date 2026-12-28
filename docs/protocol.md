# Duplicati remote-control protocol (as implemented by DupliConsole)

This document records the wire protocol DupliConsole speaks to Duplicati agents
and explains which parts are upstream-defined and which parts are DupliConsole
policy. It is written from upstream source and from traffic captured against the
stock `duplicati/duplicati-agent:2.4.1.2` image.

## 1. Version and verification basis

- Upstream release: **`v2.4.1.2_stable_2026-11-30`**, commit
  [`cf0f150878e31bda9bc5f5bc1494c3fc1c78b240`](https://github.com/duplicati/duplicati/tree/cf0f150878e31bda9bc5f5bc1494c3fc1c78b240).
- Upstream `master` inspected on **2026-12-27**, commit
  [`28e563a8b5ed39f5c96f798318c3624c84a661a7`](https://github.com/duplicati/duplicati/tree/28e563a8b5ed39f5c96f798318c3624c84a661a7).
- Stock agent image: `duplicati/duplicati-agent:2.4.1.2` (agent.docker packages).
- UI palette reference: [`duplicati/ngclient`](https://github.com/duplicati/ngclient)
  at `392daa2198c8736708869ea72ef3a6395385835a` and `@ship-ui/core@0.27.2`.
- Live checks are in [`test/integration`](../test/integration): TLS reverse proxy,
  single-use enrollment, encrypted WebSocket, settings acknowledgement, a real
  backup, callback ingestion, and a full restart with reconnect.

The hosted `api.duplicati.com` backend is not part of the open-source repository.
Everything described below as a DupliConsole choice is therefore an independent
implementation of what the open-source client requires, not a copy of a hosted
service.

## 2. Shape of the protocol

Modern Duplicati remote control (protocol version **2**) is not a single
unauthenticated "register and poll" API:

1. **Enrollment over HTTPS.** The agent POSTs machine data to
   `/remotecontrol/register`. The server either returns pending claim links or
   returns credentials immediately.
2. **Claim.** Pending agents POST the same machine data to a status link until an
   administrator approves the request and the server returns credentials.
3. **Encrypted WebSocket.** The agent connects to `serverUrl`. The first message,
   `welcome`, is plaintext and names a pinned RSA server key. From then on every
   frame is a compact JWE encrypted to the other side's RSA key.
4. **Control over the socket.** The console configures reporting destinations
   with an `updatesettings` control message. The agent heartbeats with encrypted
   application-level `ping` messages; the server answers `pong`.
5. **Status ingestion over plain HTTPS callbacks.** Duplicati POSTs activity
   snapshots and completion reports to callback URLs the console supplied in
   `updatesettings`. Those callbacks do not use the WebSocket.

The agent requires protocol version `2` in `welcome.supportedProtocolVersions`
and implements end-to-end encryption for forwarded commands. DupliConsole v1
does not send forwarded API commands, so it does not implement that extra
command-payload layer (see [section 9](#9-end-to-end-command-layer-not-used-by-dupliconsole-v1)).
It does send the reporting `updatesettings` control described in section 6.5,
including its full-replace caveat.

## 3. Endpoint map

All paths are relative to the public origin and optional prefix configured as
`BASE_URL` (for example `https://backup.example.com/dupliconsole`). DupliConsole
accepts the prefix either preserved by the reverse proxy or already stripped.

| Method | Path | Caller | Purpose |
| --- | --- | --- | --- |
| `POST` | `/remotecontrol/register` | Agent | Register a machine |
| `POST` | `/remotecontrol/claim/{statusSecret}` | Agent | Poll pending enrollment / collect credentials |
| `GET` | `/remotecontrol/certificates` | Agent | Fetch pinned server public keys |
| `GET` | `/remotecontrol/ws` | Agent | Remote-control WebSocket |
| `POST` | `/remotecontrol/report/{machineID}/{secret}` | Agent | Completion report callback |
| `POST` | `/remotecontrol/activity/{machineID}/{secret}` | Agent | Activity snapshot callback |
| `GET` | `/claim/{claimSecret}` | Administrator (browser) | Review and approve a pending machine |

`serverUrl` uses `wss://` whenever `BASE_URL` is `https://`. `ws://` is only
produced for an `http://` base (local development / loopback). Duplicati `master`
rejects an insecure registration or WebSocket URL unless it is loopback.

## 4. Registration and enrollment

### 4.1 Request

Captured from `duplicati-agent register` (agent 2.4.1.2, Linux, Docker):

```http
POST /remotecontrol/register?enrollment_token=demo-token&note=hello HTTP/1.1
Host: host.docker.internal:18250
Content-Type: application/json; charset=utf-8
Transfer-Encoding: chunked
```

Body (real capture, redacted only where noted):

```json
{
  "instanceId": "0410288d-4e88-4dd3-a633-420635da5d5f",
  "machineId": "de3eac8194e4407d89cb4147bab80b55",
  "machineName": "ed638b211254",
  "installId": "de3eac8194e4407d89cb4147bab80b55",
  "localTime": "2026-12-27T19:36:03.4935510+00:00",
  "version": "2.4.1.2",
  "packageTypeId": "linux-arm64-agent.docker",
  "operatingSystem": "Linux",
  "reducedreporting": "true",
  "enrollment_token": "demo-token",
  "note": "hello"
}
```

Facts confirmed from this capture and `RegisterForRemote.cs`:

- The request is JSON with camelCase names. The client sends it chunked; Go's
  HTTP server decodes that transparently.
- There are **no registration authentication headers or signatures**. The token
  field exists because the client copies **every query parameter from the
  registration URL into the JSON body**, overriding the defaults. DupliConsole
  uses `enrollment_token` from the body.
- `machineId`, `machineName`, `installId`, `version`, `packageTypeId` and
  `operatingSystem` are self-reported. Do not treat them as proof of identity.
- The client retries registration 10 times at 30-second intervals by default
  (local agent mode: 3 × 5 s). DupliConsole makes single-use token enrollment
  replay-safe for one hour for the same machine id (section 4.5).

### 4.2 Pending enrollment response

When the request has no `enrollment_token`, DupliConsole creates a pending
enrollment and returns:

```json
{
  "claimLink": "https://backup.example.com/dupliconsole/claim/4tK…claim-secret",
  "statusLink": "https://backup.example.com/dupliconsole/remotecontrol/claim/9Gz…status-secret",
  "retrySeconds": 5,
  "maxRetries": 100,
  "maxLifetimeSeconds": 900
}
```

The client recognizes pending data by the presence of `claimLink` and
`statusLink`. It clamps the polling interval to 1–60 seconds, the retry count to
1–100, and its overall claim wait to at most 3600 seconds. DupliConsole's pending
window is **15 minutes**; a 5-second interval over 100 attempts covers about
8 minutes of polling, after which the agent must register again.

The claim link is for the administrator's browser. The status link is posted by
the agent with the same JSON body as registration.

### 4.3 Claim status polling

While pending:

```http
POST /remotecontrol/claim/9Gz…status-secret HTTP/1.1
Content-Type: application/json; charset=utf-8

{ … same machine data as registration … }
```

```json
{
  "success": false,
  "statusMessage": "Waiting for administrator approval"
}
```

Terminal non-success states use HTTP `410` (expired) or `403` (rejected) with a
JSON body `{ "success": false, "statusMessage": "…" }`. The agent treats both
non-2xx responses and `success: false` as retryable exceptions, so it simply
stops when its retry budget is exhausted.

After the administrator approves, the next poll returns:

```json
{
  "success": true,
  "statusMessage": "Machine enrolled",
  "jwt": "mc1.YjM0…machine-id.ZjE…token-id.5mH…mac",
  "serverUrl": "wss://backup.example.com/dupliconsole/remotecontrol/ws",
  "certificateUrl": "https://backup.example.com/dupliconsole/remotecontrol/certificates",
  "serverCertificates": [
    {
      "publicKeyHash": "DbENpMkYqI0zDYJLPIjkdIiuivC_xceOs7Xc8VKLH-0",
      "publicKey": "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A…\n-----END PUBLIC KEY-----\n",
      "obtained": "2026-12-27T19:21:28.001714Z",
      "expiry": "2027-03-27T19:21:28.001714Z"
    }
  ],
  "localEncryptionKey": null,
  "settings": {}
}
```

The same poll is idempotent until the enrollment expires: if the response is
lost, retrying the status link returns the same `jwt` (the token id does not
rotate). The claim status envelope field names are fixed by the client record
`EnvelopedClaimedClientData`; extra/missing optional fields such as `settings`
are tolerated. The client verifies only that `jwt` and `serverUrl` are present
and that both URLs are secure.

### 4.4 Immediate enrollment response

With a valid single-use `enrollment_token`, registration skips pending and
returns the claimed shape immediately (no `success`/`settings` wrapper needed):

```json
{
  "jwt": "mc1.…",
  "serverUrl": "wss://backup.example.com/dupliconsole/remotecontrol/ws",
  "certificateUrl": "https://backup.example.com/dupliconsole/remotecontrol/certificates",
  "serverCertificates": [ … ],
  "localEncryptionKey": null,
  "statusMessage": "Machine enrolled"
}
```

`RegisterForRemote.RegisterClientAsync` detects this shape by the presence of
`jwt` and `serverUrl`. The client also applies any `settings` dictionary in this
response via its local control handler; DupliConsole sends settings after the
WebSocket authenticates instead.

Invalid or expired `enrollment_token` values return HTTP `401`. DupliConsole
never downgrades an explicitly supplied invalid token to a pending request.

### 4.5 Tokens and identity in DupliConsole

- **Bearer token (`jwt` field).** Duplicati treats this field as opaque: it
  never parses or verifies it. DupliConsole issues a compact HMAC token of the
  form `mc1.<machineID>.<tokenID>.<mac>` (base64url, HMAC-SHA-256). The database
  stores only the machine id and current token id, so revocation and re-enrollment
  rotate the token id without storing bearer secrets. It is deliberately not a
  JWT despite the field name.
- **Single-use enrollment tokens.** Generated in Settings, shown once, stored as
  a SHA-256 hash, and consumed by one machine. A retry with the same token and
  machine id within one hour returns the same credentials (replay-safe lost
  response). A different machine id, or a retry after that hour, is rejected.
- **Approval replaces duplicates.** Approving a machine, or token-enrolling it,
  revokes any active machine that reported the same `machineId` and closes its
  live socket. A new enrollment never modifies an existing machine's history.
- **No machine signature.** As in upstream, machine identity is credentials plus
  TLS in transit; there is no client hardware attestation.

## 5. Server keys and certificates

`GET /remotecontrol/certificates` returns a JSON array of unexpired
`MiniServerCertificate` objects (same shape as inside the claimed response).

- The client fetches this URL at startup, weekly (minimum 5 minutes between
  refreshes), and when a `welcome` names a key it does not have or the pinned
  key has expired. A non-empty usable list replaces its stored pins; an empty
  list is ignored. Keep every still-valid published key so cached clients can
  verify `welcome`.
- Duplicati compares `publicKeyHash` as an opaque string. DupliConsole defines it
  as base64url (no padding) of SHA-256 over the DER SubjectPublicKeyInfo, and
  publishes `publicKey` as PEM `PUBLIC KEY`.
- DupliConsole generates a 2048-bit RSA key with a 90-day expiry and creates a
  new active key when fewer than 14 days remain. The old key stays published
  until its expiry; existing WebSockets keep using the key they handshook with.
- `certificateUrl` and `serverUrl` must be HTTPS/WSS under `BASE_URL`;
  certificate refresh has no independent signature beyond normal TLS validation.

## 6. WebSocket transport

### 6.1 Welcome (plaintext)

Immediately after the upgrade the server sends a plaintext text frame. The
payload is a JSON **string**, so the envelope contains a second JSON document.

```json
{"from":"server","to":"client","type":"welcome","messageId":"0d5f…uuid","payload":"{\"publicKeyHash\":\"DbENpMkYqI0zDYJLPIjkdIiuivC_xceOs7Xc8VKLH-0\",\"machineName\":\"DupliConsole\",\"serverVersion\":\"dupliconsole/0.1.0\",\"supportedProtocolVersions\":[2]}","errorMessage":null}
```

Client requirements (`KeepRemoteConnection.OnMessageAsync`):

- first frame must be `welcome` with a payload and non-empty `publicKeyHash`;
- `supportedProtocolVersions` must contain `2`;
- the hash must match an unexpired pinned certificate, whose `publicKey` PEM
  parses as RSA;
- the client then generates a fresh per-connection RSA-2048 key pair.

DupliConsole uses a fresh UUID as `messageId` for every connection and requires
the encrypted `auth` reply to carry the same id. That is not upstream policy,
but it blocks replay of a captured auth frame because the id is bound into a
new challenge each time.

### 6.2 Transport encryption

Everything after `welcome` — in both directions — is compact JWE:

| Property | Value |
| --- | --- |
| Key management (`alg`) | `RSA-OAEP-256` |
| Content encryption (`enc`) | `A256CBC-HS512` |
| Extra protected headers | `"encrypted":"true"`, `"version":"1"` |
| Recipient key | Server public key for client→server; the client's per-connection public key for server→client |
| Serialization | Compact JWE in a WebSocket **text** frame |

The protected header therefore looks like:

```json
{"alg":"RSA-OAEP-256","enc":"A256CBC-HS512","encrypted":"true","version":"1"}
```

Compact JWE on the wire is five dot-separated base64url parts. Only those two
algorithms are accepted. The per-connection client RSA key is regenerated on
reconnect, so a server must not cache it across sockets.

### 6.3 Authentication

The client's first encrypted frame is the response to `welcome`: the same
`messageId`, `from` set to the client's random per-process id, `to:"server"`,
and `type:"auth"`. Its payload is an `AuthMessage` JSON string; decrypted it
looks like:

```json
{
  "from": "929b60f3-1593-45af-a8da-7971ce20db3b",
  "to": "server",
  "type": "auth",
  "messageId": "0d5f…the-welcome-id",
  "payload": "{\"token\":\"mc1.…\",\"publicKey\":\"-----BEGIN PUBLIC KEY-----\\nMIIBIjAN…\\n-----END PUBLIC KEY-----\\n\",\"clientVersion\":\"2.4.1.2\",\"protocolVersion\":2,\"metadata\":{\"client-version\":\"2.4.1.2\",\"client-id\":\"929b60f3-…\",\"machine-name\":\"8ff954b52f2c\",\"machine-id\":\"de3eac…\",\"operating-system\":\"Linux\"}}",
  "errorMessage": null
}
```

DupliConsole checks all of the following before accepting:

1. transport JWE decrypts with the server key whose hash was in `welcome`;
2. `type == "auth"`, `messageId` equals the connection's welcome id, `from` is
   non-empty;
3. `protocolVersion == 2`;
4. `token` MAC verifies and maps to an **active** machine whose current token id
   matches;
5. `publicKey` parses as an RSA public key of at least 2048 bits.

It then sends its encrypted `auth` result (same `messageId`, `from:"server"`,
`to:<clientId>`, same type):

```json
{
  "accepted": true,
  "willReplaceToken": false,
  "newToken": null
}
```

If `willReplaceToken` were true and `newToken` present, the client would persist
the replacement token and reconnect later with it. DupliConsole always rotates
by revocation/re-enrollment rather than in-band, so both fields are false/null.

### 6.4 Ping and pong

Every 60 seconds the agent sends an encrypted envelope:

```json
{
  "from": "<clientId>", "to": "server", "type": "ping",
  "messageId": "<uuid>", "payload": null, "errorMessage": null
}
```

The server answers with `type:"pong"`, the same `messageId`, `payload:null`.
That reply is sufficient; the agent only switches on the message type. If the
agent receives no message of any kind for `NoResponseTimeout` = 5 × 60 seconds,
it closes and reconnects. DupliConsole treats 150 seconds without any frame as
an idle connection and closes it; normal ping traffic keeps it alive.

### 6.5 Settings control

After authentication DupliConsole sends one encrypted control message:

```json
{
  "from": "server",
  "to": "<clientId>",
  "type": "control",
  "messageId": "<uuid>",
  "payload": "{\"command\":\"updatesettings\",\"parameters\":{\"activityurl\":\"https://backup.example.com/dupliconsole/remotecontrol/activity/<machineId>/<secret>\",\"dashboardurl\":\"https://backup.example.com/dupliconsole/\",\"reportingurl\":\"https://backup.example.com/dupliconsole/remotecontrol/report/<machineId>/<secret>\",\"reportoperations\":\"Backup\",\"settingsversion\":\"1798399663266\"}}",
  "errorMessage": null
}
```

The client handles `updatesettings` by applying reporting-related keys and
echoing the response envelope with the same `type` and `messageId`:

```json
{
  "success": true,
  "output": { "settingsversion": "1798399663266" },
  "errorMessage": null
}
```

DupliConsole sends only these parameters in v1:

| Key | Meaning |
| --- | --- |
| `reportingurl` | Added to `send-http-json-urls`; receives completion reports |
| `activityurl` | Added to `http-report-status-url`; receives activity snapshots |
| `reportoperations` | Operations accepted for reports; DupliConsole requests `Backup` only |
| `dashboardurl` | Informational dashboard link (`BASE_URL/`) |
| `settingsversion` | Milliseconds timestamp; echoed back and recorded as acknowledged |

It does **not** send `refreshsettingsby` (which would ask the agent to stay
disconnected), backup-configuration keys, restore-test intervals, license keys,
or storage credentials. The agent stores the accepted URLs and applies them to
subsequent backup operations. Both callback URLs include a per-machine secret
derived from the machine id and current token id; rotating the token id (revoke
or replacement) invalidates all old callback URLs.

> **Full-replace warning.** `updatesettings` is not a partial patch. Both stable
> 2.4.1.2 and current `master` treat `backupconfig:*` keys as a complete set:
> any backup whose `ExternalID` starts with `backupconfig:` and is not present in
> the parameters is deleted (`RemoteControllerHandler.OnControlAsync` /
> `ApplyBackupConfigs`). Those are backups that a console pushed to the agent,
> not ordinary local Duplicati backups. A read-only console that sends only the
> five reporting keys above would therefore delete backups managed by a previous
> console.
>
> DupliConsole guards the common case: on connect the agent reports its current
> callback URLs as `feature:additional-report-url` and
> `feature:additional-activity-url`. If either is non-empty and is not the exact
> callback URL DupliConsole would assign to that machine, no `updatesettings` is
> sent. The machine is marked `reportingState:"paused"` and an administrator must
> press **Confirm and enable reporting** before settings are pushed. A fresh
> agent, or one already configured by the same DupliConsole base URL, proceeds
> automatically. The agent does not expose its backup list in connect metadata,
> so a legacy `backupconfig:*` backup without any legacy callback URL cannot be
> detected; an administrator who confirms a migrated machine accepts that its
> old console-managed backups may be removed by Duplicati. This is why v1 is
> described as read-only toward local jobs, not as a safe migration tool for
> another console's pushed backup configurations.

### 6.6 Reconnect and replacement behavior

- Newest authenticated socket wins. DupliConsole closes the previous socket with
  close code `1000` and reason `replaced by a newer connection`.
- Revocation closes the socket immediately. The agent tries to reconnect with
  its stored token; authentication fails while the machine is revoked.
- Stable 2.4.1.2 reconnects on a roughly 30-second cycle. `master` randomizes
  delays: 15–60 seconds after a disconnect and 45–75 seconds after a failed
  connect. Do not rely on a specific reconnect latency.
- On every new authenticated socket the console sends `updatesettings` again.
  Settings are not considered acknowledged until the control response arrives.

## 7. Status callbacks

### 7.1 Delivery semantics

- Both callbacks are ordinary HTTPS `POST`s with
  `Content-Type: application/json`. They carry **no Authorization header** in
  upstream options; possession of the unguessable callback URL is the credential.
- Duplicati's JSON report module retries failed deliveries (default 3 attempts,
  1-second delay) and treats any non-2xx response as a failure.
  `http-report-status` posts activity snapshots without its own retry loop.
- DupliConsole returns `204 No Content` on accepted reports and deduplicates on
  ingestion. Re-delivery is therefore harmless. Unknown machine ids, revoked
  tokens, and wrong callback secrets all return `404` without detail.
- Bodies are limited to 2 MiB. Callback secrets are never written to logs or the
  event log. Control and callback URLs come only from canonical `BASE_URL`
  (never from untrusted `Host`/forwarding headers).

### 7.2 Activity snapshots

Upstream `HttpReportStatus.StatusReport` is camelCase. Representative accepted
snapshot (field values illustrative except the type names and shapes):

```json
{
  "operation": "Backup",
  "status": "Progress",
  "startedUtc": "2026-12-27T19:27:59.8944887Z",
  "reportedUtc": "2026-12-27T19:28:00.0610000Z",
  "errorMessage": null,
  "isCompleted": false,
  "backendEvents": 4,
  "logEntries": 9,
  "progress": {
    "phase": "Backup_ProcessingFiles",
    "progress": 0.42,
    "filesProcessed": 4,
    "fileSizeProcessed": 4096,
    "fileCount": 10,
    "fileSize": 10240,
    "countingFiles": false,
    "currentFilename": null,
    "currentFileOffset": 128,
    "activeTransfers": 1
  },
  "recentLogLines": ["[Info] Backup started", "[Info] Scanning files"],
  "metadata": {
    "duplicatiVersion": "2.4.1.2",
    "machineId": "de3eac8194e4407d89cb4147bab80b55",
    "backupId": "DB-1",
    "backupName": "Integration Backup",
    "machineName": "8ff954b52f2c",
    "destinationType": "file",
    "destinationHostSuffix": null,
    "installationType": "linux-arm64-agent.docker",
    "entryAssembly": "Duplicati.Agent",
    "operatingSystem": "Linux",
    "operatingSystemDetailed": "Linux …"
  }
}
```

Statuses are `Started`, `Progress`, `Completed`, `Failed`. Snapshot timing is
start, about every 30 seconds while running, and completion/failure. A
`Completed` snapshot with a non-empty `errorMessage` means files failed while
the operation returned; DupliConsole records it as a warning. Paths such as
`currentFilename` are usually absent because Duplicati redacts them by default.

DupliConsole maps `(machineID, metadata.backupId, operation, startedUtc)` to one
run. The first snapshot inserts a running job (`status:"running"`), progress
updates the metrics, and a terminal snapshot closes it. Late `Started`/`Progress`
snapshots never reopen a run already finalized by a completion report.

### 7.3 Completion reports

`SendHttpMessage` with `ResultExportFormat.Json` serializes top-level `Data`,
`Extra`, `LogLines`, and `Exception`. Only the fields DupliConsole consumes are
shown; extra result fields are ignored.

```json
{
  "Data": {
    "MainOperation": "Backup",
    "ParsedResult": "Success",
    "BeginTime": "2026-12-27T19:27:59.8944887Z",
    "EndTime": "2026-12-27T19:28:00.0966956Z",
    "Duration": "00:00:00.2022071"
  },
  "Extra": {
    "OperationName": "Backup",
    "machine-id": "de3eac8194e4407d89cb4147bab80b55",
    "backup-id": "DB-1",
    "backup-name": "Integration Backup",
    "machine-name": "8ff954b52f2c",
    "operating-system": "Linux",
    "installation-type": "linux-arm64-agent.docker",
    "destination-type": "file"
  },
  "LogLines": ["[Info] Backup started", "[Info] Backup completed successfully"],
  "Exception": null
}
```

- Server-managed backups report `backupId` as `DB-<database id>`; CLI/URL-derived
  backups report a hash. Activity metadata and the completion `Extra` carry the
  same id, which is the correlation key.
- DupliConsole correlates the report to the activity run by machine, backup id,
  operation, and `BeginTime` within 10 seconds. If no activity snapshot arrived,
  the completion report creates the run itself.
- Outcome: an `Exception` string makes the run failed. Otherwise
  `ParsedResult` `Success` → success, `Warning` → warning, `Error`/`Fatal` → failed;
  unknown or missing values are warnings. Activity warnings with an error
  message are preserved if the completion report only carries `Warning`.
- `LogLines` replaces the run's log view. Activity `recentLogLines` is retained
  separately until completion logs arrive. Upstream may legitimately send zero
  log lines, in which case the UI says so.
- Duplicate completion delivery updates the same row and does not create a
  second run or a second completion event.

In the live integration capture, the real run had
`backupId:"DB-1"`, `backupName:"Integration Backup"`, status `success`,
`result:"Success"`, with both activity and completion reports required to be
received before the check passed.

## 8. Stable `v2.4.1.2` versus `master` (2026-12-27)

| Area | Stable `v2.4.1.2` | `master` |
| --- | --- | --- |
| Registration/claim URL checks | No `RemoteEndpointValidator` file in the release tree; no explicit HTTPS check before registration | Requires HTTPS (or loopback `http` for registration/WS links and HTTPS for certificate URL) |
| Transport/auth/ping/control/claim shapes | Protocol 2, same shapes | Same |
| Command payload E2E | Protocol 2 wrapper (`RSA-OAEP-256` + `A256GCM`, gzip >2048 bytes); refused non-encrypted commands with `426` | Adds required message id (`400` then encrypted), encrypted error responses, and an 8192-entry per-connection replay tracker (`409` on duplicate id) |
| Reconnect timing | Fixed 30-second cycle | Random 15–60 s after disconnect, 45–75 s after failed connect; server-close handling separated |
| Command error response | Plaintext refusal in stable | Error response encrypted to the reply key (commit `849422b03a`) |
| Runner identity | Not present | `authrunner`/managed runner identity support |

DupliConsole targets the intersection needed by both: protocol 2 transport,
claim polling, `welcome` carrying `[2]`, encrypted auth/ping/pong/control, and
read-only reporting. It never relies on the stable client's missing HTTPS check
and always generates HTTPS/WSS URLs from an `https` `BASE_URL`.

## 9. End-to-end command layer (not used by DupliConsole v1)

For completeness, protocol 2's command layer is separate from transport JWE:

- Envelope `type:"command"`; `payload` is a JSON string
  `{"v":2,"jwe":"<compact JWE>","zip":"gzip"?}`.
- JWE uses `RSA-OAEP-256` and `A256GCM`, encrypted to the client's per-connection
  public key. Plaintexts over 2048 bytes are gzip-compressed before encryption;
  decompression is capped at 64 MiB.
- Request plaintext:
  `{"messageId":"…","replyKey":<RSA public JWK>,"request":{"method":"GET","path":"/api/v1/…","body":"<base64>?","headers":{…}?}}`.
  The response is encrypted to `replyKey` with the same wrapper and binds the
  same `messageId`.
- The client forwards allowed methods/headers to its local Duplicati API using a
  short-lived local bearer token, subject to its `ConsoleControlLevel`.

DupliConsole does not send or accept forwarded commands: no backup
configuration push, restore, restore test, update install, or arbitrary local
API proxy. This is why the WebSocket implementation only needs transport JWE.
The optional remote start/stop controls and historical log import use
Duplicati's HTTP API directly from the console, not this agent command layer;
they require a separately configured, reachable server connection.

## 10. Upstream references

Pinned stable:
[`RegisterForRemote.cs`](https://github.com/duplicati/duplicati/blob/v2.4.1.2_stable_2026-11-30/Duplicati/Library/RemoteControl/RegisterForRemote.cs),
[`KeepRemoteConnection.cs`](https://github.com/duplicati/duplicati/blob/v2.4.1.2_stable_2026-11-30/Duplicati/Library/RemoteControl/KeepRemoteConnection.cs),
[`CommandPayloadEncryption.cs`](https://github.com/duplicati/duplicati/blob/v2.4.1.2_stable_2026-11-30/Duplicati/Library/RemoteControl/CommandPayloadEncryption.cs),
[`TransportHelper.cs`](https://github.com/duplicati/duplicati/blob/v2.4.1.2_stable_2026-11-30/Duplicati/Library/RemoteControl/TransportHelper.cs),
[`SharedTypes.cs`](https://github.com/duplicati/duplicati/blob/v2.4.1.2_stable_2026-11-30/Duplicati/Library/RemoteControl/SharedTypes.cs),
[`ExchangeDataTypes.cs`](https://github.com/duplicati/duplicati/blob/v2.4.1.2_stable_2026-11-30/Duplicati/Library/RemoteControl/ExchangeDataTypes.cs).

`master` additions:
[`RemoteEndpointValidator.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Library/RemoteControl/RemoteEndpointValidator.cs),
[`ReconnectDelay.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Library/RemoteControl/ReconnectDelay.cs),
[`KeepRemoteConnection.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Library/RemoteControl/KeepRemoteConnection.cs),
[`RemoteControllerHandler.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/WebserverCore/Services/RemoteControllerHandler.cs).

Reporting:
[`HttpReportStatus.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Library/Modules/Builtin/HttpReportStatus.cs),
[`SendHttpMessage.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Library/Modules/Builtin/SendHttpMessage.cs),
[`ReportHelper.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Library/Modules/Builtin/ReportHelper.cs),
[`JsonFormatSerializer.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Library/ResultSerialization/JsonFormatSerializer.cs),
[`Runner.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Library/RestAPI/Runner.cs).

Agent entry point:
[`Duplicati/Agent/Program.cs`](https://github.com/duplicati/duplicati/blob/master/Duplicati/Agent/Program.cs).

## 11. Licensing and clean-room notes

- Upstream `duplicati/duplicati` is licensed under the **MIT License**
  (`LICENSE` in the repository). The repository separately excludes a
  `proprietary/` directory if present and the hosted `api.duplicati.com` service
  is not in the repository. Earlier handoff notes referring to GPL/LGPL do not
  match the current upstream `LICENSE`; no GPL/LGPL source was used here.
- DupliConsole is an independent Go implementation. It does not copy upstream
  C# code; the protocol facts above are documented from MIT-licensed source and
  from black-box traffic. Attribution links are retained for verification.
- The visual palette steps and typography scale in the UI are adapted from the
  MIT-licensed `@ship-ui/core@0.27.2` package used by `duplicati/ngclient`, with
  original markup, CSS and JavaScript. The bundled **Inter Tight** font is
  licensed under the SIL Open Font License 1.1; its license text is served as
  `/static/InterTight-OFL.txt`.
- No Duplicati Inc. logos, trademarks, or proprietary binaries are included.
  The product name is DupliConsole.

## 12. Known gaps and risks

- Compatibility is verified live with stock stable `2.4.1.2`. A live canary /
  `master` matrix is not part of the automated test because that image is a
  moving target; source differences are documented above and must be rechecked
  when upgrading.
- Incoming callback bodies from a real backup are verified end to end, but
  detailed sample values for every optional activity/metadata field come from
  source, not from a packet capture of each field.
- Upstream normally redacts paths and often sends no log lines unless its report
  options change; DupliConsole does not override those options.
- The hosted Duplicati backend's own JWT format, key-hash algorithm, and
  anti-abuse policy are not observable from open source. DupliConsole's choices
  are compatible with the client but are not claimed to be byte-identical to
  that service.
- `updatesettings` triggers Duplicati's full-replace handling of
  `backupconfig:*` entries. DupliConsole pauses this push for agents whose
  reported callback URLs belong to another console and requires administrator
  confirmation, but cannot inspect existing console-managed backup definitions
  without the forwarded-command layer. See section 6.5.
- Warning/error backups and the paused-migration path are covered by synthetic
  unit/HTTP tests; the live Docker run exercises the fresh-agent success path.
  Automated browser screenshot regression is not part of `go test`; desktop and
  mobile light/dark screens were checked manually during development.
- See the README for feature-level scope cuts (no backup configuration
  management, no forwarded commands, single administrator).
