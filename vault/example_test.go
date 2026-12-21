package vault_test

import (
	"log"

	"github.com/depthmark/go-ghkit"
	"github.com/depthmark/go-ghkit/vault"
)

// The README shows the body of this example; TestREADME_ExamplesAreExampleTests
// keeps them identical. It has no Output line, so go test compiles it but
// does not run it: it needs a real Vault and a pod's service account token.
func Example() {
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
}
