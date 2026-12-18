# go-ghkit/webhook

Verify a GitHub webhook delivery before a service reads it: `X-Hub-Signature-256` only, against the current and the next secret, over a body capped at a size the service names. The package is part of the root module and imports the standard library only.

```sh
go get github.com/depthmark/go-ghkit
```

## Verify a delivery

```go
current, next := readSecrets()
// Name the cap: a workflow_job delivery is a few KB, a push can be MBs.
verifier, err := webhook.NewVerifier(1<<20, current, next)
if err != nil {
	log.Fatal(err)
}

d, err := verifier.Verify(deliveryFromGitHub())
switch {
case errors.Is(err, webhook.ErrSignature):
	fmt.Println(http.StatusUnauthorized)
case errors.Is(err, webhook.ErrTooLarge):
	fmt.Println(http.StatusRequestEntityTooLarge)
case errors.Is(err, webhook.ErrContentType):
	fmt.Println(http.StatusUnsupportedMediaType)
case err != nil:
	fmt.Println(http.StatusBadRequest)
default:
	// Parse it with go-github: github.ParseWebHook(d.Event, d.Payload).
	// Count d.Secret: a rotation is done when only "next" arrives.
	fmt.Println(d.Event, d.ID, d.Secret)
}
```

This is `Example` in [`example_test.go`](example_test.go), run by `go test`. To rotate the secret, give the old one first and the new one second, switch the secret in GitHub, and count `d.Secret`: once deliveries report `SecretNext` only, make the new secret the only one.

## Receive deliveries

```go
current, next := readSecrets()
verifier, err := webhook.NewVerifier(1<<20, current, next)
if err != nil {
	log.Fatal(err)
}
handler, err := webhook.NewHandler(verifier,
	func(w http.ResponseWriter, r *http.Request, d webhook.Delivery) {
		// Queue d, then answer within GitHub's 10 seconds.
		w.WriteHeader(http.StatusAccepted)
	},
	func(w http.ResponseWriter, r *http.Request, status int, err error) {
		// Log the reason; send the client a stable code only.
		slog.WarnContext(r.Context(), "webhook refused", "status", status, "err", err)
		http.Error(w, http.StatusText(status), status)
	})
if err != nil {
	log.Fatal(err)
}
// Mount it without a method, so it answers a GET with its own 405.
mux := http.NewServeMux()
mux.Handle("/webhook", handler)
```

This is `ExampleHandler`. The `Handler` answers a verified `ping` with 200 itself, and writes a refusal's status when your function writes nothing; every other response is yours.

## What it guarantees

| You get | Or an error, and no payload |
| --- | --- |
| The event, the delivery ID, the payload byte for byte and which secret signed it, when the current or the next secret did, with every secret checked so the time taken tells neither | `ErrSignature` for a missing, repeated or malformed `X-Hub-Signature-256`, a `sha1=` or `sha512=` one, `X-Hub-Signature` alone, or another secret |
| At most the cap plus one byte read, and nothing read before the headers pass | `ErrTooLarge` for a body over the cap, whatever its signature |
| Only `application/json` | `ErrContentType`, as for a webhook set to send form-encoded payloads |
| An event name and a delivery ID safe to log | `ErrMalformed` for either outside its pattern, or a body that cannot be read |
| A verifier with one or two secrets that prints neither | `ErrInvalidConfig` for no secret, an empty one, three, or a cap under 1 byte |

GitHub signs the payload, not the headers: a replayed payload still verifies under another event name, so check the fields you act on.

## Check

Run `make ci` from the repository root.
