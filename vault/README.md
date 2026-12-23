# go-ghkit/vault

Sign a GitHub App's JWT with a key in the Transit secrets engine of HashiCorp Vault, logged in as the pod's Kubernetes service account, for [go-ghkit](../README.md). The private key never leaves Vault, and like the core module this one imports the standard library only.

```sh
go get github.com/depthmark/go-ghkit/vault
```

## Sign as a Kubernetes service account

```go
key, err := vault.NewKey(vault.Config{
	Address:   "https://vault.example.com:8200",
	AuthMount: "kubernetes",
	Role:      "github-sts",
	Mount:     "transit",
	Key:       "github-app",
	TokenFile: vault.ServiceAccountTokenFile,
})
if err != nil {
	log.Fatal(err)
}
// The key is a ghkit.Signer: the App signs its JWT in Vault.
app, err := ghkit.New(ghkit.ClientID("Iv23liAbCdEf0123"), key)
if err != nil {
	log.Fatal(err)
}
_ = app // look up installations and ask for tokens as with a PEM
```

This is `Example` in [`example_test.go`](example_test.go), compiled by `go test`. Every field but `CACertFile` is required, the two mount paths included, and the package never reads the environment: no `VAULT_ADDR`, no `VAULT_TOKEN`. Set `CACertFile` to a PEM file when Vault's certificate comes from a private certificate authority.

Vault must answer over https. An `http://` address is refused: the service account token, the Vault token and every signature would cross the network in clear.

## Set up Vault

The commands below use the default mount paths, `transit` and `kubernetes`, and the names of the example.

1. Import the App's PEM as a key that can only sign and never be exported. Transit takes the key as base64 PKCS #8:

   ```sh
   openssl pkcs8 -topk8 -nocrypt -in app.pem -outform DER | base64 | tr -d '\n' > app.b64
   vault transit import transit/keys/github-app @app.b64 type=rsa-2048 exportable=false allow_plaintext_backup=false
   rm app.b64
   ```

2. Write a policy that allows `update` on that key's sign path and nothing else:

   ```sh
   vault policy write github-app-sign - <<'EOF'
   path "transit/sign/github-app" {
     capabilities = ["update"]
   }
   EOF
   ```

3. Bind the pod's service account to that policy through a Kubernetes auth role:

   ```sh
   vault write auth/kubernetes/role/github-sts \
     bound_service_account_names=github-sts \
     bound_service_account_namespaces=github-sts \
     token_policies=github-app-sign \
     token_ttl=1h
   ```

4. Pass the pod's service account token as `TokenFile`: `ServiceAccountTokenFile`, or the path of a token projected for the audience the role sets with `audience`.

## What it guarantees

| You get | Or an error, and no signature |
| --- | --- |
| Nothing sent to Vault and no token read before the first signature | `ErrInvalidConfig` for an address that is not https, a bad mount path, role or key name, an empty `TokenFile`, or a `CACertFile` with no certificate |
| One login for concurrent signatures, its Vault token kept until three quarters of its lease, the token file read again at each login | `ErrLoginRefused` naming the role, Vault's status and messages, and the usual cause |
| One sign call per App JWT, `prehashed` with `sha2-256` and `pkcs1v15`, at most 4 seconds, never retried | `ErrSignRefused` the same way; after a 403 only, the Vault token is forgotten, so the next signature logs in again |
| The Vault token sent to `Address` only, over TLS 1.2 or later, with no redirect followed | `ErrUnexpectedAnswer` for an answer with no token or no signature, or larger than 64 KiB |
| Errors and `Key.String` without the service account token, the Vault token or the digest | A connection error naming the address, for a Vault that does not answer or a certificate that does not verify |

## Check

Run `make ci` from the repository root. It lints, race-tests and scans this module as well as the root one.
